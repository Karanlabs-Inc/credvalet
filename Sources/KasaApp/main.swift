import KasaDaemon

// Must come first, before anything of AppKit or SwiftUI is touched: when
// the daemon starts a command for `kasa run`, it re-executes this program,
// and that copy becomes the command right here.
Trampoline.runIfRequested()

KasaApp.main()
