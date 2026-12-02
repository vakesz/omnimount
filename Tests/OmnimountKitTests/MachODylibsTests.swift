import XCTest
@testable import OmnimountKit

/// Lector de Mach-O sobre imágenes sintetizadas y binarios del sistema, y
/// clasificación de la capa FUSE que necesita una herramienta.
final class MachODylibsTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("omnimount-macho-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    // MARK: - Construcción de imágenes

    private static let lcLoadDylib: UInt32 = 0xc
    private static let lcLoadWeakDylib: UInt32 = 0x8000_0018
    private static let lcReexportDylib: UInt32 = 0x8000_001f
    private static let lcLazyLoadDylib: UInt32 = 0x20
    private static let lcLoadUpwardDylib: UInt32 = 0x8000_0023
    private static let lcUUID: UInt32 = 0x1b
    private static let lcIDDylib: UInt32 = 0xd

    private func le32(_ value: UInt32) -> [UInt8] {
        [UInt8(value & 0xff), UInt8(value >> 8 & 0xff), UInt8(value >> 16 & 0xff), UInt8(value >> 24)]
    }

    private func be32(_ value: UInt32) -> [UInt8] { le32(value).reversed() }

    private func be64(_ value: UInt64) -> [UInt8] {
        be32(UInt32(value >> 32)) + be32(UInt32(value & 0xffff_ffff))
    }

    private func dylibCommand(_ cmd: UInt32, _ name: String) -> [UInt8] {
        var nameBytes = Array(name.utf8) + [0]
        while (24 + nameBytes.count) % 8 != 0 { nameBytes.append(0) }
        return le32(cmd) + le32(UInt32(24 + nameBytes.count)) + le32(24)
            + le32(2) + le32(0x10000) + le32(0x10000) + nameBytes
    }

    private func uuidCommand() -> [UInt8] {
        le32(Self.lcUUID) + le32(24) + [UInt8](repeating: 0xab, count: 16)
    }

    private func thin(_ commands: [[UInt8]], magic: UInt32 = 0xfeed_facf,
                      sizeofcmds: UInt32? = nil, ncmds: UInt32? = nil) -> [UInt8] {
        let body = commands.flatMap { $0 }
        let header = le32(magic) + le32(0x0100_000c) + le32(0) + le32(2)
            + le32(ncmds ?? UInt32(commands.count)) + le32(sizeofcmds ?? UInt32(body.count))
            + le32(0) + le32(0)
        return header + body
    }

    private func fat(_ slices: [[UInt8]], is64: Bool) -> [UInt8] {
        let entrySize = is64 ? 32 : 20
        var offset = 8 + slices.count * entrySize
        var table: [UInt8] = []
        var payload: [UInt8] = []
        for slice in slices {
            let aligned = (offset + 4095) / 4096 * 4096
            payload += [UInt8](repeating: 0, count: aligned - offset)
            offset = aligned
            if is64 {
                table += be32(0x0100_000c) + be32(0) + be64(UInt64(offset)) + be64(UInt64(slice.count))
                    + be32(12) + be32(0)
            } else {
                table += be32(0x0100_000c) + be32(0) + be32(UInt32(offset)) + be32(UInt32(slice.count))
                    + be32(12)
            }
            payload += slice
            offset += slice.count
        }
        return be32(is64 ? 0xcafe_babf : 0xcafe_babe) + be32(UInt32(slices.count)) + table + payload
    }

    private func names(_ bytes: [UInt8]) -> [String]? {
        MachODylibs.installNames(in: Data(bytes))
    }

    private lazy var sample: [UInt8] = thin([
        dylibCommand(Self.lcIDDylib, "/usr/local/lib/self.dylib"),
        dylibCommand(Self.lcLoadDylib, "@rpath/libfuse-t.dylib"),
        uuidCommand(),
        dylibCommand(Self.lcLoadWeakDylib, "/usr/lib/libweak.dylib"),
        dylibCommand(Self.lcReexportDylib, "/usr/lib/libreexport.dylib"),
        dylibCommand(Self.lcLazyLoadDylib, "/usr/lib/liblazy.dylib"),
        dylibCommand(Self.lcLoadUpwardDylib, "/usr/lib/libSystem.B.dylib"),
    ])

    // MARK: - Imágenes válidas

    func testThinImageListsEveryDylibLoadCommand() {
        XCTAssertEqual(names(sample), [
            "@rpath/libfuse-t.dylib",
            "/usr/lib/libweak.dylib",
            "/usr/lib/libreexport.dylib",
            "/usr/lib/liblazy.dylib",
            "/usr/lib/libSystem.B.dylib",
        ])
        XCTAssertEqual(names(thin([])), [])
    }

    func testFatImagesReturnTheUnionOfTheirSlices() {
        let first = thin([dylibCommand(Self.lcLoadDylib, "/usr/lib/libSystem.B.dylib"),
                          dylibCommand(Self.lcLoadDylib, "/usr/local/lib/libfuse.2.dylib")])
        let second = thin([dylibCommand(Self.lcLoadDylib, "/usr/lib/libSystem.B.dylib"),
                           dylibCommand(Self.lcLoadWeakDylib, "@rpath/libfuse-t.dylib")])
        let expected = ["/usr/lib/libSystem.B.dylib", "/usr/local/lib/libfuse.2.dylib",
                        "@rpath/libfuse-t.dylib"]
        XCTAssertEqual(names(fat([first, second], is64: false)), expected)
        XCTAssertEqual(names(fat([first, second], is64: true)), expected)
    }

    func testFatImageIgnoresUnreadableAndThirtyTwoBitSlices() {
        let good = thin([dylibCommand(Self.lcLoadDylib, "/usr/lib/libSystem.B.dylib")])
        let thirtyTwoBit = thin([dylibCommand(Self.lcLoadDylib, "/usr/lib/libold.dylib")],
                                magic: 0xfeed_face)
        let garbage = [UInt8](repeating: 0x41, count: 64)
        XCTAssertEqual(names(fat([thirtyTwoBit, garbage, good], is64: false)),
                       ["/usr/lib/libSystem.B.dylib"])
        XCTAssertNil(names(fat([thirtyTwoBit, garbage], is64: true)))
    }

    // MARK: - Entradas mal formadas

    func testEveryTruncationOfAThinImageReturnsNil() {
        for length in 0..<sample.count {
            XCTAssertNil(names(Array(sample.prefix(length))), "length \(length)")
        }
    }

    func testEveryTruncationOfAFatImageIsSafe() {
        let image = fat([sample, sample], is64: true)
        for length in stride(from: 0, to: image.count, by: 7) {
            _ = names(Array(image.prefix(length)))
        }
        XCTAssertNil(names(Array(image.prefix(4096 + 40))))
    }

    func testGarbageAndUnsupportedFormatsReturnNil() {
        XCTAssertNil(names([]))
        XCTAssertNil(names(Array("#!/bin/sh\necho hi\n".utf8)))
        XCTAssertNil(names([UInt8](repeating: 0xff, count: 4096)))
        // Mach-O de 32 bits y de 64 bits big-endian: no admitidos.
        XCTAssertNil(names(thin([], magic: 0xfeed_face)))
        XCTAssertNil(names(be32(0xfeed_facf) + [UInt8](repeating: 0, count: 28)))
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<200 {
            var bytes = (0..<Int.random(in: 0..<512, using: &generator)).map { _ in
                UInt8.random(in: 0...255, using: &generator)
            }
            if bytes.count >= 4, Bool.random(using: &generator) {
                let magic: [UInt8] = [[0xcf, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe],
                                      [0xca, 0xfe, 0xba, 0xbf]].randomElement(using: &generator)!
                bytes.replaceSubrange(0..<4, with: magic)
            }
            _ = names(bytes)
        }
    }

    func testOversizedOrInconsistentHeadersReturnNil() {
        let body = dylibCommand(Self.lcLoadDylib, "/usr/lib/libSystem.B.dylib")
        XCTAssertNil(names(thin([body], sizeofcmds: 0xffff_ffff)))
        XCTAssertNil(names(thin([body], sizeofcmds: UInt32(MachODylibs.maxLoadCommandBytes + 8))))
        XCTAssertNil(names(thin([body], ncmds: 0xffff_ffff)))
        XCTAssertNil(names(thin([body], ncmds: 2)))
        // sizeofcmds menor que el comando: el comando no cabe.
        XCTAssertNil(names(thin([body], sizeofcmds: 16)))

        // Un sizeofcmds de 16 MiB + 8 se rechaza aunque los datos existan.
        var large = thin([body], sizeofcmds: UInt32(MachODylibs.maxLoadCommandBytes + 8))
        large += [UInt8](repeating: 0, count: MachODylibs.maxLoadCommandBytes + 8 - body.count)
        XCTAssertNil(names(large))
    }

    func testMalformedLoadCommandsReturnNil() {
        func command(cmdsize: UInt32, nameOffset: UInt32, tail: [UInt8]) -> [UInt8] {
            le32(Self.lcLoadDylib) + le32(cmdsize) + le32(nameOffset) + le32(0) + le32(0) + le32(0) + tail
        }
        let name = Array("/usr/lib/x.dylib".utf8) + [0, 0, 0, 0, 0, 0, 0, 0]
        // cmdsize 0 y menor que 8.
        XCTAssertNil(names(thin([le32(Self.lcUUID) + le32(0)])))
        XCTAssertNil(names(thin([le32(Self.lcUUID) + le32(4) + le32(0)])))
        // cmdsize mayor que lo que queda.
        XCTAssertNil(names(thin([command(cmdsize: 4096, nameOffset: 24, tail: name)])))
        // Comando dylib más corto que dylib_command.
        XCTAssertNil(names(thin([le32(Self.lcLoadDylib) + le32(16) + le32(24) + le32(0)])))
        // Desplazamiento del nombre fuera del comando o dentro de la cabecera.
        let size = UInt32(24 + name.count)
        XCTAssertNil(names(thin([command(cmdsize: size, nameOffset: size, tail: name)])))
        XCTAssertNil(names(thin([command(cmdsize: size, nameOffset: 0xffff_fff0, tail: name)])))
        XCTAssertNil(names(thin([command(cmdsize: size, nameOffset: 8, tail: name)])))
        // Nombre sin terminador dentro del comando.
        XCTAssertNil(names(thin([command(cmdsize: 32, nameOffset: 24, tail: Array("abcdefgh".utf8))])))
        // El mismo comando bien formado se lee.
        XCTAssertEqual(names(thin([command(cmdsize: size, nameOffset: 24, tail: name)])),
                       ["/usr/lib/x.dylib"])
    }

    func testMalformedFatHeadersReturnNil() {
        let slice = thin([dylibCommand(Self.lcLoadDylib, "/usr/lib/libSystem.B.dylib")])
        XCTAssertNil(names(be32(0xcafe_babe) + be32(0)))
        XCTAssertNil(names(be32(0xcafe_babe) + be32(UInt32(MachODylibs.maxFatSlices + 1))
                           + [UInt8](repeating: 0, count: 4096)))
        XCTAssertNil(names(be32(0xcafe_babe) + be32(0xffff_ffff)))
        // Porción fuera del fichero.
        XCTAssertNil(names(be32(0xcafe_babe) + be32(1)
                           + be32(0x0100_000c) + be32(0) + be32(0xffff_f000) + be32(4096) + be32(12)))
        XCTAssertNil(names(be32(0xcafe_babf) + be32(1)
                           + be32(0x0100_000c) + be32(0) + be64(0xffff_ffff_ffff_fff0) + be64(4096)
                           + be32(12) + be32(0)))
        // Tamaño declarado de la porción menor que sus comandos de carga.
        var image = fat([slice], is64: false)
        image.replaceSubrange(20..<24, with: be32(40))
        XCTAssertNil(names(image))
    }

    // MARK: - Ficheros

    func testSystemBinaryLinksLibSystem() throws {
        for path in ["/usr/bin/true", "/bin/ls"] where FileManager.default.fileExists(atPath: path) {
            let list = try XCTUnwrap(MachODylibs.installNames(atPath: path), path)
            XCTAssertTrue(list.contains("/usr/lib/libSystem.B.dylib"), "\(path): \(list)")
        }
    }

    func testFileEntryPointRejectsSymlinksDirectoriesAndText() throws {
        let image = directory.appendingPathComponent("tool")
        try Data(sample).write(to: image)
        XCTAssertEqual(MachODylibs.installNames(atPath: image.path), names(sample))

        let link = directory.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: image)
        XCTAssertNil(MachODylibs.installNames(atPath: link.path))
        XCTAssertNil(MachODylibs.installNames(atPath: directory.path))
        XCTAssertNil(MachODylibs.installNames(atPath: directory.appendingPathComponent("missing").path))

        let text = directory.appendingPathComponent("script")
        try Data("#!/bin/sh\n".utf8).write(to: text)
        XCTAssertNil(MachODylibs.installNames(atPath: text.path))

        let truncated = directory.appendingPathComponent("truncated")
        try Data(sample.prefix(sample.count - 1)).write(to: truncated)
        XCTAssertNil(MachODylibs.installNames(atPath: truncated.path))
    }

    func testToolRequirementFollowsSymlinksToTheTool() throws {
        let image = directory.appendingPathComponent("fuse2fs-real")
        try Data(sample).write(to: image)
        let link = directory.appendingPathComponent("fuse2fs")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: image)
        XCTAssertEqual(ToolLocator.fuseRequirement(ofToolAt: link.path), .fuseT)
        XCTAssertEqual(ToolLocator.fuseRequirement(ofToolAt: "/usr/bin/true"), .unspecified)
        XCTAssertEqual(ToolLocator.fuseRequirement(ofToolAt: directory.appendingPathComponent("none").path),
                       .unspecified)

        let macFUSETool = directory.appendingPathComponent("ntfs-3g")
        try Data(thin([dylibCommand(Self.lcLoadDylib, "/usr/local/lib/libosxfuse.2.dylib")]))
            .write(to: macFUSETool)
        XCTAssertEqual(ToolLocator.fuseRequirement(ofToolAt: macFUSETool.path), .macFUSE)
    }

    // MARK: - Clasificación

    func testClassification() {
        let cases: [([String], FuseRequirement)] = [
            (["/usr/local/lib/libfuse-t.dylib"], .fuseT),
            (["@rpath/libfuse-t.dylib", "/usr/lib/libSystem.B.dylib"], .fuseT),
            (["/usr/local/lib/libfuse-t-1.0.dylib"], .fuseT),
            (["/usr/local/lib/libfuse.2.dylib"], .unspecified),
            (["/usr/local/lib/libfuse3.4.dylib"], .unspecified),
            (["@rpath/libfuse3.dylib"], .unspecified),
            (["/usr/lib/libSystem.B.dylib"], .unspecified),
            ([], .unspecified),
            (["/Library/Filesystems/macfuse.fs/Contents/Resources/libfuse.2.dylib"], .macFUSE),
            (["/usr/local/lib/libosxfuse.2.dylib"], .macFUSE),
            (["/usr/local/lib/libOSXFUSE.dylib"], .macFUSE),
            (["/opt/homebrew/opt/MacFUSE/lib/libfuse.2.dylib"], .macFUSE),
            (["/usr/local/lib/libosxfuse.2.dylib", "@rpath/libfuse-t.dylib"], .fuseT),
            (["/usr/local/lib/notlibfuse-t.dylib"], .unspecified),
        ]
        for (installNames, expected) in cases {
            XCTAssertEqual(FuseRequirement.classify(installNames: installNames), expected, "\(installNames)")
        }
    }

    func testDiagnosisAccountsForTheToolRequirement() {
        func diagnosis(macFUSE: Bool, fuseT: Bool, ext: FuseRequirement,
                       ntfs: FuseRequirement) -> ToolLocator.Diagnosis {
            ToolLocator.Diagnosis(macFUSE: macFUSE, fuseT: fuseT, fuse2fs: "/x/fuse2fs",
                                  ntfs3g: "/x/ntfs-3g", e2fsck: nil, ntfsfix: nil,
                                  fuse2fsRequirement: ext, ntfs3gRequirement: ntfs)
        }
        let onlyMacFUSE = diagnosis(macFUSE: true, fuseT: false, ext: .fuseT, ntfs: .unspecified)
        XCTAssertFalse(onlyMacFUSE.canMountExt)
        XCTAssertTrue(onlyMacFUSE.canMountNTFS)
        XCTAssertTrue(onlyMacFUSE.needsFuseTButOnlyMacFUSE)

        let withFuseT = diagnosis(macFUSE: true, fuseT: true, ext: .fuseT, ntfs: .fuseT)
        XCTAssertTrue(withFuseT.canMountExt && withFuseT.canMountNTFS)
        XCTAssertFalse(withFuseT.needsFuseTButOnlyMacFUSE)

        let onlyFuseT = diagnosis(macFUSE: false, fuseT: true, ext: .macFUSE, ntfs: .fuseT)
        XCTAssertFalse(onlyFuseT.canMountExt)
        XCTAssertTrue(onlyFuseT.canMountNTFS)
        XCTAssertFalse(onlyFuseT.needsFuseTButOnlyMacFUSE)
        XCTAssertTrue(onlyFuseT.needsMacFUSEButOnlyFuseT)
        XCTAssertFalse(onlyMacFUSE.needsMacFUSEButOnlyFuseT)
        XCTAssertFalse(withFuseT.needsMacFUSEButOnlyFuseT)

        let homebrew = diagnosis(macFUSE: true, fuseT: false, ext: .macFUSE, ntfs: .macFUSE)
        XCTAssertTrue(homebrew.canMountExt && homebrew.canMountNTFS)
        XCTAssertFalse(homebrew.needsFuseTButOnlyMacFUSE)
        XCTAssertFalse(homebrew.needsMacFUSEButOnlyFuseT)

        let noLayer = diagnosis(macFUSE: false, fuseT: false, ext: .unspecified, ntfs: .unspecified)
        XCTAssertFalse(noLayer.canMountExt || noLayer.canMountNTFS || noLayer.needsFuseTButOnlyMacFUSE
                       || noLayer.needsMacFUSEButOnlyFuseT)

        let missingTools = ToolLocator.Diagnosis(macFUSE: true, fuseT: false, fuse2fs: nil, ntfs3g: nil,
                                                 e2fsck: nil, ntfsfix: nil,
                                                 fuse2fsRequirement: .fuseT, ntfs3gRequirement: .fuseT)
        XCTAssertFalse(missingTools.needsFuseTButOnlyMacFUSE)

        let missingMacFUSETools = ToolLocator.Diagnosis(macFUSE: false, fuseT: true, fuse2fs: nil, ntfs3g: nil,
                                                        e2fsck: nil, ntfsfix: nil,
                                                        fuse2fsRequirement: .macFUSE, ntfs3gRequirement: .macFUSE)
        XCTAssertFalse(missingMacFUSETools.needsMacFUSEButOnlyFuseT)
    }
}
