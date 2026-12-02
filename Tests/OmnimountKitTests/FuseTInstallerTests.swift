import XCTest
@testable import OmnimountKit

/// Guion de instalación de FUSE-T. Nunca instala nada: se ejecuta solo la
/// verificación, o el guion completo con herramientas sustitutas.
final class FuseTInstallerTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("omnimount-fuset-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    // MARK: - URL de descarga

    func testAcceptsOnlyReleasePackageURLs() {
        let accepted = [
            "https://github.com/macos-fuse-t/fuse-t/releases/download/1.2.9/fuse-t-macos-installer-1.2.9.pkg",
            "https://github.com/macos-fuse-t/fuse-t/releases/download/1.3.0_beta/fuse-t.pkg",
        ]
        let rejected = [
            "https://github.com/macos-fuse-t/fuse-t/releases/download/1.2.9/fuse-t.dmg",
            "http://github.com/macos-fuse-t/fuse-t/releases/download/1.2.9/fuse-t.pkg",
            "https://github.com/other/fuse-t/releases/download/1.2.9/fuse-t.pkg",
            "https://example.com/macos-fuse-t/fuse-t/releases/download/1.2.9/fuse-t.pkg",
            "https://github.com/macos-fuse-t/fuse-t/releases/download/../../../other/x.pkg",
            "https://github.com/macos-fuse-t/fuse-t/releases/download/%2e%2e/x.pkg",
            "https://github.com/macos-fuse-t/fuse-t/releases/download/1.2.9/x.pkg?a=.pkg",
            "https://github.com/macos-fuse-t/fuse-t/releases/download.evil.com/x.pkg",
        ]
        for text in accepted {
            XCTAssertTrue(FuseTInstaller.isAcceptedAssetURL(URL(string: text)!), text)
        }
        for text in rejected {
            guard let url = URL(string: text) else { continue }
            XCTAssertFalse(FuseTInstaller.isAcceptedAssetURL(url), text)
        }
        XCTAssertTrue(FuseTInstaller.isAcceptedAssetURL(FuseTInstaller.fallbackURL))
    }

    func testPicksFirstAcceptedAssetFromReleaseJSON() throws {
        let json = """
        {"assets": [
          {"browser_download_url": "https://example.com/fuse-t.pkg"},
          {"browser_download_url": "https://github.com/macos-fuse-t/fuse-t/releases/download/1.3.0/notes.txt"},
          {"browser_download_url": "https://github.com/macos-fuse-t/fuse-t/releases/download/1.3.0/fuse-t-macos-installer-1.3.0.pkg"}
        ]}
        """
        XCTAssertEqual(
            FuseTInstaller.pickAssetURL(fromReleaseJSON: Data(json.utf8))?.absoluteString,
            "https://github.com/macos-fuse-t/fuse-t/releases/download/1.3.0/fuse-t-macos-installer-1.3.0.pkg")
        let none = #"{"assets": [{"browser_download_url": "https://example.com/fuse-t.pkg"}]}"#
        XCTAssertNil(FuseTInstaller.pickAssetURL(fromReleaseJSON: Data(none.utf8)))
        XCTAssertNil(FuseTInstaller.pickAssetURL(fromReleaseJSON: Data("not json".utf8)))
    }

    // MARK: - Resultado del AppleScript

    func testOutcomeMapsErrorNumbers() {
        XCTAssertEqual(FuseTInstaller.outcome(hadError: false, errorNumber: nil), .installed)
        XCTAssertEqual(FuseTInstaller.outcome(hadError: true, errorNumber: -128), .cancelled)
        for code in [91, 92, 93] {
            XCTAssertEqual(FuseTInstaller.outcome(hadError: true, errorNumber: code), .notVerified)
        }
        for code in [1, 90, 94, -1_743] {
            XCTAssertEqual(FuseTInstaller.outcome(hadError: true, errorNumber: code), .failed)
        }
        XCTAssertEqual(FuseTInstaller.outcome(hadError: true, errorNumber: nil), .failed)
    }

    // MARK: - Texto del guion

    func testScriptQuotesPathAndUsesAbsoluteToolPaths() throws {
        let path = "/private/var/folders/x/with space/it's here.pkg"
        let script = FuseTInstaller.installScript(packagePath: path)
        XCTAssertTrue(script.contains("src=" + ScriptQuoting.posixShellQuote(path)))
        XCTAssertTrue(script.contains("(6DY7Z4SVDZ)") || script.contains(#"\(6DY7Z4SVDZ\)"#))
        XCTAssertEqual(FuseTInstaller.teamIdentifier, "6DY7Z4SVDZ")
        for tool in ["/usr/bin/mktemp", "/bin/cp", "/bin/rm", "/usr/sbin/spctl",
                     "/usr/sbin/pkgutil", "/usr/bin/grep", "/usr/sbin/installer"] {
            XCTAssertTrue(script.contains("'\(tool)'"), tool)
        }
        XCTAssertTrue(script.contains("/private/var/tmp/omnimount-fuse-t.XXXXXX"))
        XCTAssertTrue(script.contains("trap cleanup EXIT"))

        let verify = FuseTInstaller.verificationScript(packagePath: path)
        XCTAssertFalse(verify.contains("installer'"))

        // Sintaxis POSIX válida y la ruta llega intacta a la variable.
        for text in [script, verify] {
            XCTAssertTrue(try ShellRunner.run("/bin/sh", ["-n", "-c", text]).succeeded)
        }
        let firstLine = String(script.split(separator: "\n")[0])
        let echoed = try ShellRunner.run("/bin/sh", ["-c", firstLine + "\nprintf '%s' \"$src\""])
        XCTAssertEqual(echoed.stdout, path)
    }

    func testAppleScriptWrapsTheInstallScript() {
        let path = #"/tmp/a "quoted" \ path.pkg"#
        let source = FuseTInstaller.appleScript(packagePath: path)
        XCTAssertEqual(source,
                       "do shell script "
                       + ScriptQuoting.appleScriptStringLiteral(FuseTInstaller.installScript(packagePath: path))
                       + " with administrator privileges")
    }

    // MARK: - Ejecución real de la verificación (sin root)

    func testVerificationRejectsAFileThatIsNotAPackage() throws {
        let fake = directory.appendingPathComponent("fake installer's.pkg")
        try Data("not a package\n".utf8).write(to: fake)
        let before = try workDirectories()

        let script = FuseTInstaller.verificationScript(packagePath: fake.path)
        let result = try ShellRunner.run("/bin/sh", ["-c", script])

        XCTAssertEqual(result.exitCode, FuseTInstaller.ExitCode.assessmentRejected)
        XCTAssertEqual(result.exitCode, 91)
        XCTAssertTrue(try workDirectories().subtracting(before).isEmpty)
        XCTAssertTrue(FileManager.default.fileExists(atPath: fake.path))
    }

    private func workDirectories() throws -> Set<String> {
        Set(try FileManager.default.contentsOfDirectory(atPath: "/private/var/tmp")
            .filter { $0.hasPrefix("omnimount-fuse-t.") })
    }

    // MARK: - Lógica del guion con herramientas sustitutas

    private static let goodOutput = """
    Package "fuse-t-macos-installer-1.2.9.pkg":
       Status: signed by a developer certificate issued by Apple for distribution
       Notarization: trusted by the Apple notary service
       Certificate Chain:
        1. Developer ID Installer: alex fishman (6DY7Z4SVDZ)
           Expires: 2027-02-01 22:12:15 +0000
           ------------------------------------------------------------------------
        2. Developer ID Certification Authority
        3. Apple Root CA
    """

    /// Ejecuta el guion con spctl, pkgutil e installer sustituidos.
    private func runStubbed(install: Bool, spctlStatus: Int32 = 0,
                            pkgutilOutput: String = goodOutput, pkgutilStatus: Int32 = 0,
                            installerStatus: Int32 = 0) throws -> (ShellResult, String?) {
        let stubs = directory.appendingPathComponent("stubs \(UUID().uuidString)")
        let work = directory.appendingPathComponent("work")
        try FileManager.default.createDirectory(at: stubs, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: work, withIntermediateDirectories: true)
        let output = stubs.appendingPathComponent("pkgutil.out")
        try Data(pkgutilOutput.utf8).write(to: output)
        let installerLog = stubs.appendingPathComponent("installer.log")

        func stub(_ name: String, _ body: String) throws -> String {
            let url = stubs.appendingPathComponent(name)
            try Data(("#!/bin/sh\n" + body + "\n").utf8).write(to: url)
            try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
            return url.path
        }
        let q = ScriptQuoting.posixShellQuote
        var tools = FuseTInstaller.Tools()
        tools.spctl = try stub("spctl", "exit \(spctlStatus)")
        tools.pkgutil = try stub("pkgutil", "/bin/cat \(q(output.path))\nexit \(pkgutilStatus)")
        tools.installer = try stub("installer", """
            [ "$1" = -pkg ] && [ "$3" = -target ] && [ "$4" = / ] || exit 64
            /usr/bin/cmp -s "$2" \(q(directory.appendingPathComponent("pkg.pkg").path)) || exit 65
            printf '%s' "$2" > \(q(installerLog.path))
            exit \(installerStatus)
            """)
        tools.workTemplate = work.path + "/omnimount-fuse-t.XXXXXX"

        let pkg = directory.appendingPathComponent("pkg.pkg")
        try Data("package bytes".utf8).write(to: pkg)
        let script = FuseTInstaller.script(packagePath: pkg.path, install: install, tools: tools)
        let result = try ShellRunner.run("/bin/sh", ["-c", script])
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: work.path), [],
                       "the private directory is removed")
        let installed = try? String(contentsOf: installerLog, encoding: .utf8)
        return (result, installed)
    }

    func testStubbedScriptInstallsTheCopyWhenEveryCheckPasses() throws {
        let (verify, notInstalled) = try runStubbed(install: false)
        XCTAssertEqual(verify.exitCode, 0, verify.stderr)
        XCTAssertNil(notInstalled)

        let (install, installed) = try runStubbed(install: true)
        XCTAssertEqual(install.exitCode, 0, install.stderr)
        let copy = try XCTUnwrap(installed)
        XCTAssertTrue(copy.hasSuffix("/fuse-t.pkg"), copy)
        XCTAssertTrue(copy.contains("/work/omnimount-fuse-t."), copy)
    }

    func testStubbedScriptPropagatesInstallerFailure() throws {
        let (result, _) = try runStubbed(install: true, installerStatus: 7)
        XCTAssertEqual(result.exitCode, 7)
    }

    func testStubbedScriptRejectsEachFailedCheck() throws {
        let other = Self.goodOutput.replacingOccurrences(of: "alex fishman (6DY7Z4SVDZ)",
                                                         with: "Someone Else (ABCDE12345)")
        let suffixed = Self.goodOutput.replacingOccurrences(of: "(6DY7Z4SVDZ)",
                                                            with: "(6DY7Z4SVDZ) extra")
        let applicationCert = Self.goodOutput.replacingOccurrences(
            of: "Developer ID Installer: alex", with: "Developer ID Application: alex")
        let unsignedStatus = Self.goodOutput.replacingOccurrences(
            of: "Status: signed by a developer certificate issued by Apple for distribution",
            with: "Status: signed by untrusted certificate")
        let teamOnlySecond = """
        Package "x.pkg":
           Status: signed by a developer certificate issued by Apple for distribution
           Certificate Chain:
            1. Developer ID Installer: Someone Else (ABCDE12345)
            2. Developer ID Installer: alex fishman (6DY7Z4SVDZ)
        """
        let noChain = """
        Package "x.pkg":
           Status: signed by a developer certificate issued by Apple for distribution
        """
        let trailingSpace = Self.goodOutput.replacingOccurrences(of: "(6DY7Z4SVDZ)",
                                                                 with: "(6DY7Z4SVDZ)  ")

        XCTAssertEqual(try runStubbed(install: true, spctlStatus: 3).0.exitCode, 91)
        XCTAssertEqual(try runStubbed(install: true, pkgutilStatus: 1).0.exitCode, 92)
        for output in [other, suffixed, applicationCert, unsignedStatus, teamOnlySecond, noChain] {
            let (result, installed) = try runStubbed(install: true, pkgutilOutput: output)
            XCTAssertEqual(result.exitCode, 93, output)
            XCTAssertNil(installed, output)
        }
        XCTAssertEqual(try runStubbed(install: false, pkgutilOutput: trailingSpace).0.exitCode, 0)
    }
}
