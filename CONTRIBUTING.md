# Contributing to Android Image Repacker Toolkit

Contributions, bug reports, and suggestions are welcome! Whether you are porting a ROM, fixing support for a new vendor partition, or improving build speeds, your help is appreciated.

## Getting Started

1. **Fork** the repository on GitHub.
2. **Clone** your fork locally:
   ```bash
   git clone https://github.com/your-username/android-image-repack.git
   cd android-image-repack
   ```
3. Create a feature branch:
   ```bash
   git checkout -b feature/awesome-fix
   ```

## Development Guidelines

- **Python Version**: Ensure compatibility with Python 3.8+.
- **Standard Library First**: Keep external dependencies minimal so users don't have to troubleshoot `pip install` on fresh ROM-building machines.
- **Cross-Platform Friendly**:
  - Always handle paths using `pathlib.Path` or `os.path`.
  - Always enforce `encoding="utf-8"` when reading or writing files.
  - Avoid bare Unicode symbols in console output that crash Windows codepage `cp1252`.
- **Run the Tests**:
  Before submitting a PR, ensure all unit tests pass:
  ```bash
  python -m unittest discover tests
  ```

## Submitting Pull Requests

1. Commit your changes with clear, descriptive commit messages.
2. Push to your fork:
   ```bash
   git push origin feature/awesome-fix
   ```
3. Open a Pull Request against the `main` branch with a summary of the problem and the solution.