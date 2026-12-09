# Contributing to GreenDPI Circumvention

Contributions, bug reports, and performance improvements are welcome.

## Development Standards

- **Language:** Modern C++20 targeting native Win64 (`x86_64-w64-mingw32-g++` or MSVC), zero non-system runtime DLL dependencies (`-static -static-libgcc -static-libstdc++`).
- **Verification (LBBDSA):** Every pull request must pass the GitHub Actions `windows-latest` CI workflow:
  1. Native Windows compilation of `SingGreenRouter.exe` with 0 errors.
  2. Native Windows unit tests (`tests/test_core.cpp`, `9/9 PASS`).
  3. Live Windows VM LBBDSA harness (`tests/win_lbbdsa_harness.py`) verifying Mock-DPI surgical SNI splitting, Wintun adapter lifecycle, Win32 memory/handle/GDI stability, and `PrintWindow` UI screenshots.
- **No Secrets:** Never commit `.ini` files containing personal data, logs, or API tokens.
