# macOS on iPad

Early developer preview of macOS Golden Gate 27 running natively (bare metal) on iPad Pro 11-inch (A12Z). Requires [iPad Pro 11-inch (A12Z)](https://support.apple.com/118452), [Waveshare RP2350-USB-A](https://www.amazon.com/waveshare-Development-Raspberry-Dual-Architecture-Microcontroller/dp/B0DXF4WPRV/), [short USB-C to USB-A data cable](https://www.amazon.com/dp/B0CP29QP99), [USB-C to USB-C data cable](https://www.amazon.com/ZeroneTeck-Data-Cable-20Gbps-Video/dp/B0C9MGJM78), and Mac with Apple silicon for tethered boot.

Work on drivers, compatibility, stability, and performance is ongoing. As of right now, iPad Pro 11-inch (A12Z) boots to macOS desktop with the following features working:
- Built-in macOS features and apps broadly work with performance that feels similar to MacBook Air (M1)
- Display and power: Metal acceleration with Liquid Glass, 120 Hz ProMotion, brightness, sleep, and wake
- Input: multi-touch display, Apple Pencil (2nd generation), Magic Keyboard, Logitech Combo Touch, and hardware buttons
- Media: speakers, microphone, front and rear cameras, as well as hardware video encode and decode
- Connectivity: Wi-Fi, Bluetooth, USB-C, and external displays

To get started, run:
```
git clone https://github.com/nfzerox/macOSOniPad.git
cd macOSOniPad
git pull
./start.sh
```

If you run into issues or need help with setup, point [Codex](https://chatgpt.com/codex), [Antigravity](https://antigravity.google), or [Claude Code](https://claude.com/product/claude-code) at this repository and ask it to diagnose live and fix the issue. Because many issues can be specific to your setup, this is usually the fastest way to troubleshoot.

Contributions are welcome! If you find a fix, please [open a pull request](https://github.com/nfzerox/macOSOniPad/pulls). If you don't have access to a frontier coding agent, [create a new issue on Github](https://github.com/nfzerox/macOSOniPad/issues).