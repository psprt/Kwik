# Kwik macOS Menu Bar (SwiftUI)

Lightweight bilingual (ZH / EN) native macOS menu-bar companion connecting to a local `kwik` core daemon (`http://127.0.0.1:10811`).

## Build & Ad-Hoc Sign (Zero Paid Developer Certificate Required)

```bash
cd clients/macos-menubar
swift build -c release
codesign --force --deep --sign - .build/release/KwikMenuBar
open .build/release/KwikMenuBar
```

> If Gatekeeper prompts on first launch, right-click the binary and choose **Open**, or run `xattr -cr .build/release/KwikMenuBar`.
