import AppKit
import ServiceManagement
import SwiftUI
import OmnimountKit

/// Asistente de configuración: chequeo en vivo de dependencias y permisos,
/// con botones de acción para cada paso pendiente.
struct SetupView: View {
    @EnvironmentObject private var mountController: MountController

    @State private var fuseLayer: FuseLayer = .none
    @State private var fuse2fsPath: String?
    @State private var ntfs3gPath: String?
    @State private var e2fsckPath: String?
    @State private var helperReachable = false
    @State private var helperHasFDA = false
    /// Error de la última comprobación del helper (si no respondió).
    @State private var helperError: String?
    /// Versión de protocolo de un helper antiguo que sigue en marcha.
    @State private var helperOutdatedVersion: String?
    @State private var copiedCommand: String?
    @State private var setupNotice: String?
    /// Resultado de la última instalación de FUSE-T, si no terminó bien.
    @State private var fuseInstallError: String?
    /// FUSE-T instalado, macFUSE no, y las herramientas en uso enlazan macFUSE.
    @State private var toolsNeedMacFUSE = false
    @AppStorage("menuTextSize") private var menuTextSize = MenuTextSize.normal.rawValue
    @AppStorage("openInNewFinderWindow") private var openInNewFinderWindow = false

    /// `.macFUSENeedsFuseT`: macFUSE instalado, FUSE-T no, y las
    /// herramientas que usa la app enlazan FUSE-T.
    enum FuseLayer { case fuseT, macFUSE, macFUSENeedsFuseT, none }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(L10n.t("app.setup.title"))
                .font(.title2.bold())
                .padding(.bottom, 8)

            Text(L10n.t("app.setup.intro"))
                .font(.callout)
                .foregroundStyle(.secondary)
                .padding(.bottom, 10)

            stepRow(
                done: fuseLayerReady,
                title: fuseLayerTitle,
                detail: L10n.t("app.setup.fuseDetail"),
                actionLabel: installingFuseT
                    ? L10n.t("app.setup.installing")
                    : L10n.t("app.setup.installFuse"),
                action: { installFuseT() }
            )

            if toolsNeedMacFUSE {
                Label(L10n.t("app.setup.toolsNeedMacFuse"), systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .padding(.leading, 30)
            }

            if let fuseInstallError {
                Label(fuseInstallError, systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .padding(.leading, 30)
            }

            stepRow(
                done: fuse2fsPath != nil,
                title: fuse2fsPath.map { "fuse2fs — \($0)" } ?? L10n.t("app.setup.fuse2fsTitle"),
                detail: L10n.t("app.setup.bundled"),
                actionLabel: L10n.t("app.setup.copyCommand"),
                action: { copy("make fuse2fs") }
            )

            stepRow(
                done: ntfs3gPath != nil,
                title: ntfs3gPath.map { "ntfs-3g — \($0)" } ?? L10n.t("app.setup.ntfsTitle"),
                detail: L10n.t("app.setup.ntfsDetail"),
                actionLabel: L10n.t("app.setup.copyCommand"),
                action: { copy("make ntfs3g") }
            )

            stepRow(
                done: e2fsckPath != nil,
                title: L10n.t("app.setup.e2fsTitle"),
                detail: L10n.t("app.setup.e2fsDetail"),
                actionLabel: L10n.t("app.setup.copyCommand"),
                action: { copy("make fuse2fs") }
            )

            if #available(macOS 13.0, *) {
                // Build sin Team ID: el helper rechazará la app; registrar,
                // reparar o dar Acceso total al disco no lo resuelve.
                let signingRejected = mountController.helper.isRejectedBySigning
                stepRow(
                    done: mountController.helper.state == .enabled,
                    title: L10n.t("app.setup.helperTitle"),
                    detail: signingRejected
                        ? L10n.t("app.setup.signingDetail")
                        : L10n.t("app.setup.helperDetail"),
                    actionLabel: mountController.helper.state == .requiresApproval ? L10n.t("app.setup.openLoginItems") : L10n.t("app.common.enableHelper"),
                    showsAction: !signingRejected,
                    action: {
                        if mountController.helper.state == .requiresApproval {
                            SMAppService.openSystemSettingsLoginItems()
                        } else {
                            mountController.helper.install()
                        }
                    }
                )

                stepRow(
                    done: helperReachable && helperHasFDA,
                    title: helperFDATitle,
                    detail: helperFDADetail,
                    actionLabel: helperNotResponding
                        ? L10n.t("app.setup.repairHelper")
                        : L10n.t("app.setup.openFda"),
                    showsAction: !signingRejected,
                    action: {
                        if helperNotResponding {
                            // Des-registrar mata el daemon: no hacerlo con
                            // operaciones en curso.
                            guard !mountController.hasActiveOperations else {
                                setupNotice = L10n.t("app.alert.repairBusy")
                                return
                            }
                            setupNotice = nil
                            mountController.helper.repair()
                            DispatchQueue.main.asyncAfter(deadline: .now() + 3) { refresh() }
                        } else if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                            NSWorkspace.shared.open(url)
                        }
                    }
                )
            } else {
                // macOS 12: el helper sin contraseña (SMAppService) no existe.
                // No es un paso pendiente; se informa de que se pedirá la
                // contraseña de administrador al montar.
                infoRow(
                    title: L10n.t("app.setup.adminTitle"),
                    detail: L10n.t("app.setup.adminDetail"))
            }

            if let notice = setupNotice {
                Label(notice, systemImage: "exclamationmark.triangle")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .padding(.top, 6)
            }

            if let copied = copiedCommand {
                Label(L10n.t("app.setup.copied", copied), systemImage: "doc.on.clipboard")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.top, 6)
            }

            Divider().padding(.vertical, 4)

            Text(L10n.t("app.setup.preferences"))
                .font(.headline)
            HStack {
                Text(L10n.t("app.setup.textSize"))
                Spacer()
                Picker("", selection: $menuTextSize) {
                    ForEach(MenuTextSize.allCases) { size in
                        Text(size.label).tag(size.rawValue)
                    }
                }
                .labelsHidden()
                .frame(width: 160)
            }
            Toggle(L10n.t("app.setup.newWindow"),
                   isOn: $openInNewFinderWindow)

            Spacer()

            HStack {
                if allDone {
                    Label(L10n.t("app.setup.ready"), systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                }
                Spacer()
                Button(L10n.t("app.setup.checkAgain")) { refresh() }
            }
        }
        .padding(20)
        .frame(width: 560, height: 600, alignment: .topLeading)
        .onAppear { refresh() }
    }

    /// Registrado como activo pero sin responder al XPC: candidato a reparación.
    private var helperNotResponding: Bool {
        mountController.helper.state == .enabled && !helperReachable
    }

    private var fuseLayerReady: Bool {
        fuseLayer == .fuseT || fuseLayer == .macFUSE
    }

    private var allDone: Bool {
        fuseLayerReady && !toolsNeedMacFUSE && fuse2fsPath != nil && ntfs3gPath != nil
            && e2fsckPath != nil && mountController.helper.state == .enabled
            && helperReachable && helperHasFDA
    }

    private var fuseLayerTitle: String {
        switch fuseLayer {
        case .fuseT: return L10n.t("app.setup.fuseT")
        case .macFUSE: return L10n.t("app.setup.macFuse")
        case .macFUSENeedsFuseT: return L10n.t("app.setup.macFuseNeedsFuseT")
        case .none: return L10n.t("app.setup.fuseNeeded")
        }
    }

    private var helperFDADetail: String {
        if mountController.helper.isRejectedBySigning {
            return L10n.t("app.setup.fdaNeedsHelper")
        }
        if let version = helperOutdatedVersion {
            return L10n.t("app.setup.helperOutdated", version, HelperConstants.protocolVersion)
        }
        if helperNotResponding {
            let stuck = L10n.t("app.setup.helperStuck")
            guard let error = helperError else { return stuck }
            return stuck + "\n" + L10n.t("app.setup.helperError", error)
        }
        return L10n.t("app.setup.fdaHint")
    }

    private var helperFDATitle: String {
        if !helperReachable { return L10n.t("app.setup.fdaWaiting") }
        return helperHasFDA
            ? L10n.t("app.setup.fdaOk")
            : L10n.t("app.setup.fdaMissing")
    }

    @ViewBuilder
    private func stepRow(done: Bool, title: String, detail: String,
                         actionLabel: String, showsAction: Bool = true,
                         action: @escaping () -> Void) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: done ? "checkmark.circle.fill" : "circle")
                .foregroundStyle(done ? .green : .red)
                .font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.body.weight(.medium))
                Text(detail).font(.caption).foregroundStyle(.secondary)
                if !done && showsAction {
                    Button(actionLabel, action: action)
                        .controlSize(.small)
                        .padding(.top, 2)
                }
            }
            Spacer()
        }
        .padding(.vertical, 5)
    }

    /// Fila informativa (ni pendiente ni completada): un punto neutro y texto,
    /// sin botón de acción. Para pasos que no aplican en esta versión de macOS.
    private func infoRow(title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "info.circle")
                .foregroundStyle(.secondary)
                .font(.title3)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.body.weight(.medium))
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
        }
        .padding(.vertical, 5)
    }

    private func copy(_ command: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(command, forType: .string)
        copiedCommand = command
    }

    @State private var installingFuseT = false

    /// Descarga el pkg oficial de FUSE-T y lo instala con diálogo de admin.
    /// El guion de FuseTInstaller comprueba la firma del paquete (Team ID de
    /// FUSE-T) sobre una copia propia de root antes de instalarla.
    private func installFuseT() {
        guard !installingFuseT else { return }
        installingFuseT = true
        fuseInstallError = nil
        // Resolver la última release en GitHub; si la API falla o no da un
        // .pkg de las releases de FUSE-T, caer a una versión conocida y, en
        // último término, abrir la página de releases.
        let resolve: (@escaping (URL) -> Void) -> Void = { done in
            URLSession.shared.dataTask(with: FuseTInstaller.latestReleaseAPI) { data, _, _ in
                done(data.flatMap(FuseTInstaller.pickAssetURL(fromReleaseJSON:))
                     ?? FuseTInstaller.fallbackURL)
            }.resume()
        }
        resolve { url in
        URLSession.shared.downloadTask(with: url) { temp, response, error in
            let pkg = FileManager.default.temporaryDirectory.appendingPathComponent("fuse-t-installer.pkg")
            var downloaded = false
            if let temp, error == nil,
               (response as? HTTPURLResponse)?.statusCode == 200 {
                try? FileManager.default.removeItem(at: pkg)
                downloaded = (try? FileManager.default.moveItem(at: temp, to: pkg)) != nil
            }
            guard downloaded else {
                DispatchQueue.main.async {
                    installingFuseT = false
                    NSWorkspace.shared.open(FuseTInstaller.latestReleasePage)
                }
                return
            }
            let script = FuseTInstaller.appleScript(packagePath: pkg.path)
            DispatchQueue.global().async {
                var errInfo: NSDictionary?
                let result = NSAppleScript(source: script)?.executeAndReturnError(&errInfo)
                try? FileManager.default.removeItem(at: pkg)
                let number = (errInfo?[NSAppleScript.errorNumber] as? NSNumber)?.intValue
                let detail = errInfo?[NSAppleScript.errorMessage] as? String
                let outcome = FuseTInstaller.outcome(hadError: result == nil || errInfo != nil,
                                                     errorNumber: number)
                DispatchQueue.main.async {
                    installingFuseT = false
                    switch outcome {
                    case .installed, .cancelled:
                        fuseInstallError = nil
                    case .notVerified:
                        fuseInstallError = L10n.t("app.setup.fuseInstallUnverified")
                        NSWorkspace.shared.open(FuseTInstaller.latestReleasePage)
                    case .failed:
                        fuseInstallError = L10n.t("app.setup.fuseInstallFailed",
                                                  detail ?? number.map(String.init) ?? "?")
                    }
                    refresh()
                }
            }
        }.resume()
        }
    }

    private func refresh() {
        // El diagnóstico usa las mismas herramientas que la app (ToolLocator.find)
        // y lee qué capa FUSE enlaza cada una.
        let d = ToolLocator.diagnose()
        if d.fuseT {
            fuseLayer = .fuseT
            fuseInstallError = nil
        } else if d.needsFuseTButOnlyMacFUSE {
            fuseLayer = .macFUSENeedsFuseT
        } else if d.macFUSE {
            fuseLayer = .macFUSE
        } else {
            fuseLayer = .none
        }
        toolsNeedMacFUSE = d.needsMacFUSEButOnlyFuseT
        fuse2fsPath = d.fuse2fs
        ntfs3gPath = d.ntfs3g
        e2fsckPath = d.e2fsck

        mountController.helper.refreshState()
        if mountController.helper.state == .enabled {
            mountController.helper.probe { result in
                switch result {
                case .ok(let hasFDA):
                    helperReachable = true
                    helperHasFDA = hasFDA
                    helperError = nil
                    helperOutdatedVersion = nil
                case .outdated(let version):
                    helperReachable = false
                    helperHasFDA = false
                    helperError = nil
                    helperOutdatedVersion = version
                case .unreachable(let error):
                    helperReachable = false
                    helperHasFDA = false
                    helperError = error
                    helperOutdatedVersion = nil
                }
            }
        } else {
            helperReachable = false
            helperHasFDA = false
            helperError = nil
            helperOutdatedVersion = nil
        }
    }
}
