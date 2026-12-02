import Foundation

/// Lector mínimo de Mach-O: devuelve los nombres de instalación de las
/// bibliotecas dinámicas que enlaza un ejecutable.
///
/// Admite Mach-O de 64 bits little-endian (MH_MAGIC_64) y ficheros
/// universales (FAT_MAGIC y FAT_MAGIC_64, cabeceras big-endian). En un
/// universal se devuelve la unión de los nombres de todas las porciones de
/// 64 bits que se puedan leer, en orden de aparición y sin repetidos; las
/// porciones ilegibles o de otro formato se ignoran.
///
/// Solo lee cabeceras y comandos de carga (`sizeofcmds`), con un tope total
/// de `maxLoadCommandBytes`. Cualquier entrada truncada o incoherente
/// devuelve nil; nunca se lee fuera de los límites.
public enum MachODylibs {
    /// Tope total de bytes de comandos de carga que se leen (todas las porciones).
    public static let maxLoadCommandBytes = 16 * 1024 * 1024
    /// Máximo de porciones de un fichero universal.
    public static let maxFatSlices = 64

    static let mhMagic64: UInt32 = 0xfeed_facf
    static let fatMagic: UInt32 = 0xcafe_babe
    static let fatMagic64: UInt32 = 0xcafe_babf
    static let machHeader64Size = 32
    static let dylibCommandSize = 24

    static let lcReqDyld: UInt32 = 0x8000_0000
    /// LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB,
    /// LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB.
    static let dylibCommands: Set<UInt32> = [
        0xc, 0x18 | lcReqDyld, 0x1f | lcReqDyld, 0x20, 0x23 | lcReqDyld,
    ]

    /// Lee `count` bytes desde `offset`; nil si no están todos disponibles.
    typealias Reader = (_ offset: UInt64, _ count: Int) -> [UInt8]?

    /// Nombres de instalación de `data`; nil si no es un Mach-O admitido o
    /// está mal formado.
    public static func installNames(in data: Data) -> [String]? {
        let bytes = [UInt8](data)
        return installNames { offset, count in
            guard count >= 0, offset <= UInt64(bytes.count),
                  UInt64(count) <= UInt64(bytes.count) - offset else { return nil }
            let start = Int(offset)
            return Array(bytes[start..<start + count])
        }
    }

    /// Igual que `installNames(in:)` leyendo el fichero en `path`. No sigue
    /// un enlace simbólico final y solo acepta ficheros regulares.
    public static func installNames(atPath path: String) -> [String]? {
        let descriptor = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        var info = stat()
        guard fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG else { return nil }
        let fileSize = UInt64(max(info.st_size, 0))
        return installNames { offset, count in
            guard count >= 0, offset <= fileSize, UInt64(count) <= fileSize - offset,
                  offset <= UInt64(Int64.max) else { return nil }
            var buffer = [UInt8](repeating: 0, count: count)
            var done = 0
            while done < count {
                let n = buffer.withUnsafeMutableBytes { raw in
                    pread(descriptor, raw.baseAddress! + done, count - done, off_t(offset) + off_t(done))
                }
                if n < 0, errno == EINTR { continue }
                guard n > 0 else { return nil }
                done += n
            }
            return buffer
        }
    }

    static func installNames(reader: Reader) -> [String]? {
        guard let magicBytes = reader(0, 4) else { return nil }
        let magicLE = readUInt32LE(magicBytes, 0)
        let magicBE = readUInt32BE(magicBytes, 0)
        var budget = maxLoadCommandBytes
        if magicLE == mhMagic64 {
            return thinNames(reader: reader, base: 0, sliceSize: nil, budget: &budget)
        }
        guard magicBE == fatMagic || magicBE == fatMagic64 else { return nil }
        return fatNames(reader: reader, is64: magicBE == fatMagic64, budget: &budget)
    }

    private static func fatNames(reader: Reader, is64: Bool, budget: inout Int) -> [String]? {
        guard let header = reader(0, 8) else { return nil }
        let count = Int(readUInt32BE(header, 4))
        guard count > 0, count <= maxFatSlices else { return nil }
        let entrySize = is64 ? 32 : 20
        guard let table = reader(8, count * entrySize) else { return nil }
        var names: [String] = []
        var seen: Set<String> = []
        var parsedAny = false
        for index in 0..<count {
            let at = index * entrySize
            let offset: UInt64
            let size: UInt64
            if is64 {
                offset = readUInt64BE(table, at + 8)
                size = readUInt64BE(table, at + 16)
            } else {
                offset = UInt64(readUInt32BE(table, at + 8))
                size = UInt64(readUInt32BE(table, at + 12))
            }
            guard let slice = thinNames(reader: reader, base: offset, sliceSize: size,
                                        budget: &budget) else { continue }
            parsedAny = true
            for name in slice where seen.insert(name).inserted {
                names.append(name)
            }
        }
        return parsedAny ? names : nil
    }

    /// Mach-O de 64 bits en `base`. `sliceSize` (porciones de un universal)
    /// limita además cabecera y comandos al tamaño declarado de la porción.
    private static func thinNames(reader: Reader, base: UInt64, sliceSize: UInt64?,
                                  budget: inout Int) -> [String]? {
        guard let header = reader(base, machHeader64Size),
              readUInt32LE(header, 0) == mhMagic64 else { return nil }
        let ncmds = Int(readUInt32LE(header, 16))
        let sizeofcmds = Int(readUInt32LE(header, 20))
        guard sizeofcmds <= budget else { return nil }
        if let sliceSize {
            guard UInt64(machHeader64Size) + UInt64(sizeofcmds) <= sliceSize else { return nil }
        }
        // Cada comando ocupa al menos 8 bytes.
        guard ncmds <= sizeofcmds / 8 else { return nil }
        let (start, overflow) = base.addingReportingOverflow(UInt64(machHeader64Size))
        guard !overflow, let commands = reader(start, sizeofcmds) else { return nil }
        budget -= sizeofcmds

        var names: [String] = []
        var cursor = 0
        for _ in 0..<ncmds {
            guard cursor + 8 <= commands.count else { return nil }
            let cmd = readUInt32LE(commands, cursor)
            let cmdsize = Int(readUInt32LE(commands, cursor + 4))
            guard cmdsize >= 8, cmdsize <= commands.count - cursor else { return nil }
            if dylibCommands.contains(cmd) {
                guard cmdsize >= dylibCommandSize else { return nil }
                let nameOffset = Int(readUInt32LE(commands, cursor + 8))
                guard nameOffset >= dylibCommandSize, nameOffset < cmdsize else { return nil }
                let field = commands[(cursor + nameOffset)..<(cursor + cmdsize)]
                guard let end = field.firstIndex(of: 0),
                      let name = String(bytes: field[field.startIndex..<end], encoding: .utf8)
                else { return nil }
                names.append(name)
            }
            cursor += cmdsize
        }
        return names
    }

    static func readUInt32LE(_ bytes: [UInt8], _ at: Int) -> UInt32 {
        UInt32(bytes[at]) | UInt32(bytes[at + 1]) << 8
            | UInt32(bytes[at + 2]) << 16 | UInt32(bytes[at + 3]) << 24
    }

    static func readUInt32BE(_ bytes: [UInt8], _ at: Int) -> UInt32 {
        UInt32(bytes[at]) << 24 | UInt32(bytes[at + 1]) << 16
            | UInt32(bytes[at + 2]) << 8 | UInt32(bytes[at + 3])
    }

    static func readUInt64BE(_ bytes: [UInt8], _ at: Int) -> UInt64 {
        UInt64(readUInt32BE(bytes, at)) << 32 | UInt64(readUInt32BE(bytes, at + 4))
    }
}

/// Capa FUSE que necesita una herramienta según las bibliotecas que enlaza.
public enum FuseRequirement: String, Sendable, Equatable {
    case fuseT
    case macFUSE
    /// Sin indicios de ninguna de las dos (o fichero ilegible). Un nombre
    /// como "libfuse.2.dylib" o "libfuse3" no basta: FUSE-T también instala
    /// /usr/local/lib/libfuse3.4.dylib.
    case unspecified

    /// FUSE-T si algún nombre termina en un componente que empieza por
    /// "libfuse-t"; si no, macFUSE si alguno contiene "/macfuse" u "osxfuse"
    /// (sin distinguir mayúsculas) o cuelga de /Library/Filesystems/macfuse.fs.
    public static func classify(installNames: [String]) -> FuseRequirement {
        if installNames.contains(where: { ($0 as NSString).lastPathComponent.hasPrefix("libfuse-t") }) {
            return .fuseT
        }
        let macFUSE = installNames.contains { name in
            let lower = name.lowercased()
            return lower.contains("/macfuse") || lower.contains("osxfuse")
                || lower.hasPrefix("/library/filesystems/macfuse.fs/")
        }
        return macFUSE ? .macFUSE : .unspecified
    }

    /// true si la capa instalada sirve para una herramienta con este requisito.
    public func isSatisfied(fuseTInstalled: Bool, macFUSEInstalled: Bool) -> Bool {
        switch self {
        case .fuseT: return fuseTInstalled
        case .macFUSE: return macFUSEInstalled
        case .unspecified: return fuseTInstalled || macFUSEInstalled
        }
    }
}
