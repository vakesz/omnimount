import Foundation

/// Datos y guion de instalación del paquete oficial de FUSE-T.
///
/// La app descarga el .pkg en el directorio temporal del usuario y lo
/// instala como root con `do shell script … with administrator privileges`
/// (que ejecuta /bin/sh). El guion copia el paquete a un directorio propio
/// de root y hace todas las comprobaciones y la instalación sobre esa copia,
/// de modo que el fichero comprobado es el mismo que se instala.
public enum FuseTInstaller {
    /// Team ID del certificado "Developer ID Installer" con el que se firma
    /// FUSE-T. `pkgutil --check-signature` sobre el pkg 1.2.9 muestra
    /// "1. Developer ID Installer: alex fishman (6DY7Z4SVDZ)".
    public static let teamIdentifier = "6DY7Z4SVDZ"

    /// Prefijo de las URLs de descarga de las releases de FUSE-T.
    public static let releaseDownloadPrefix = "https://github.com/macos-fuse-t/fuse-t/releases/download/"

    /// Página de la última release (instalación manual).
    public static let latestReleasePage = URL(string: "https://github.com/macos-fuse-t/fuse-t/releases/latest")!

    /// API de GitHub con la última release.
    public static let latestReleaseAPI = URL(string: "https://api.github.com/repos/macos-fuse-t/fuse-t/releases/latest")!

    /// Versión conocida, si la API no responde o no da un .pkg aceptable.
    public static let fallbackURL = URL(string: releaseDownloadPrefix + "1.2.9/fuse-t-macos-installer-1.2.9.pkg")!

    /// Códigos de salida propios del guion. Cualquier otro código distinto
    /// de 0 procede de `installer`.
    public enum ExitCode {
        /// No se pudo crear el directorio privado o copiar el paquete.
        public static let preparationFailed: Int32 = 90
        /// `spctl --assess --type install` no acepta el paquete.
        public static let assessmentRejected: Int32 = 91
        /// `pkgutil --check-signature` terminó con error.
        public static let signatureCheckFailed: Int32 = 92
        /// La firma no es de un certificado de Apple o el primer certificado
        /// de la cadena no es un "Developer ID Installer" de `teamIdentifier`.
        public static let teamMismatch: Int32 = 93

        /// Códigos que indican que el paquete no superó la verificación.
        public static let verificationFailures: Set<Int32> = [
            assessmentRejected, signatureCheckFailed, teamMismatch,
        ]
    }

    /// Número de error de AppleScript cuando el usuario cancela el diálogo
    /// de administrador.
    public static let userCancelledErrorNumber = -128

    /// Resultado de ejecutar el AppleScript de instalación, según el número
    /// de error (`NSAppleScript.errorNumber`; con `do shell script`, el código
    /// de salida del guion).
    public enum Outcome: Equatable, Sendable {
        case installed
        case cancelled
        case notVerified
        case failed
    }

    /// `errorNumber` nil y `hadError` false: sin error. Error sin número: fallo.
    public static func outcome(hadError: Bool, errorNumber: Int?) -> Outcome {
        guard hadError else { return .installed }
        guard let errorNumber else { return .failed }
        if errorNumber == userCancelledErrorNumber { return .cancelled }
        if let code = Int32(exactly: errorNumber), ExitCode.verificationFailures.contains(code) {
            return .notVerified
        }
        return .failed
    }

    /// true si `url` es un .pkg publicado en las releases de FUSE-T. El resto
    /// de la ruta solo admite letras, cifras, ".", "-", "_" y "/", sin "..".
    public static func isAcceptedAssetURL(_ url: URL) -> Bool {
        let text = url.absoluteString
        guard text.hasPrefix(releaseDownloadPrefix), text.hasSuffix(".pkg") else { return false }
        let rest = text.dropFirst(releaseDownloadPrefix.count)
        guard !rest.contains("..") else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_/")
        return rest.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    /// Primera URL de descarga aceptada en el JSON de una release de GitHub
    /// (`assets[].browser_download_url`); nil si no hay ninguna.
    public static func pickAssetURL(fromReleaseJSON data: Data) -> URL? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let assets = json["assets"] as? [[String: Any]] else { return nil }
        for asset in assets {
            guard let text = asset["browser_download_url"] as? String,
                  let url = URL(string: text),
                  isAcceptedAssetURL(url) else { continue }
            return url
        }
        return nil
    }

    /// Rutas absolutas de las herramientas que usa el guion. Los tests las
    /// sustituyen por sustitutos que no necesitan root.
    struct Tools {
        var mktemp = "/usr/bin/mktemp"
        var cp = "/bin/cp"
        var rm = "/bin/rm"
        var spctl = "/usr/sbin/spctl"
        var pkgutil = "/usr/sbin/pkgutil"
        var grep = "/usr/bin/grep"
        var installer = "/usr/sbin/installer"
        /// Plantilla de `mktemp -d`: directorio 0700 del usuario que ejecuta.
        var workTemplate = "/private/var/tmp/omnimount-fuse-t.XXXXXX"
    }

    /// Guion /bin/sh que comprueba e instala el paquete descargado en
    /// `packagePath`. Pensado para ejecutarse como root.
    public static func installScript(packagePath: String) -> String {
        script(packagePath: packagePath, install: true, tools: Tools())
    }

    /// Solo la parte de verificación de `installScript`: termina con 0 si el
    /// paquete la supera y no instala nada. No necesita root.
    public static func verificationScript(packagePath: String) -> String {
        script(packagePath: packagePath, install: false, tools: Tools())
    }

    /// Fuente AppleScript que ejecuta `installScript` con privilegios de
    /// administrador.
    public static func appleScript(packagePath: String) -> String {
        "do shell script "
            + ScriptQuoting.appleScriptStringLiteral(installScript(packagePath: packagePath))
            + " with administrator privileges"
    }

    static func script(packagePath: String, install: Bool, tools: Tools) -> String {
        let q = ScriptQuoting.posixShellQuote
        let statusLine = "Status: signed by a developer certificate issued by Apple"
        // Primera entrada de la cadena: "1. Developer ID Installer: <nombre> (<Team ID>)".
        let leafPattern = #"^ *1\. Developer ID Installer: .* \("# + teamIdentifier + #"\)[[:space:]]*$"#
        var lines = [
            "src=\(q(packagePath))",
            "work=$(\(q(tools.mktemp)) -d \(q(tools.workTemplate))) || exit \(ExitCode.preparationFailed)",
            "cleanup() { \(q(tools.rm)) -rf \"$work\"; }",
            "trap cleanup EXIT",
            "pkg=\"$work/fuse-t.pkg\"",
            "\(q(tools.cp)) -- \"$src\" \"$pkg\" || exit \(ExitCode.preparationFailed)",
            "\(q(tools.spctl)) --assess --type install \"$pkg\" >/dev/null 2>&1 || exit \(ExitCode.assessmentRejected)",
            "out=$(\(q(tools.pkgutil)) --check-signature \"$pkg\" 2>&1) || exit \(ExitCode.signatureCheckFailed)",
            "printf '%s\\n' \"$out\" | \(q(tools.grep)) -qF \(q(statusLine)) || exit \(ExitCode.teamMismatch)",
            "leaf=$(printf '%s\\n' \"$out\" | \(q(tools.grep)) -m1 -E '^ *1\\. ')",
            "printf '%s\\n' \"$leaf\" | \(q(tools.grep)) -qE \(q(leafPattern)) || exit \(ExitCode.teamMismatch)",
        ]
        if install {
            lines.append("\(q(tools.installer)) -pkg \"$pkg\" -target / || exit $?")
        }
        lines.append("exit 0")
        return lines.joined(separator: "\n") + "\n"
    }
}
