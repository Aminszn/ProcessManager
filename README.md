# ProcessMonitor

**A Windows Process Inspection, Memory Forensics, and Static Executable Analysis Tool**

ProcessMonitor is a Windows-focused systems inspection and digital forensics application built with Python and Rust.

The application provides capabilities for inspecting running processes, examining process memory, acquiring forensic evidence, analyzing executable structures, and investigating process threads, heaps, modules, and network activity.

The project uses a hybrid architecture: Python provides the application interface and orchestration layer, while Rust implements the native Windows process inspection, memory operations, and executable analysis engine.

The objective is to provide a practical environment for Windows process investigation and forensic analysis, with an emphasis on native system interaction, evidence integrity, and modular architecture.

## Features

### 1. Process Monitoring and Inspection

ProcessMonitor provides live process enumeration and detailed process inspection.

Implemented capabilities include:

- Live process enumeration.
- Process information collection.
- Process identification and parent-process information.
- Executable path and command-line inspection.
- Working directory and process metadata inspection.
- Process memory usage information.
- Network connection enumeration.
- Process module enumeration.
- Process thread enumeration.
- Process inspection and navigation through the TUI.

### 2. Process and Thread Management

The Rust backend provides native Windows process and thread management operations.

Implemented capabilities include:

- Process suspension and resumption.
- Process termination.
- Process priority inspection and modification.
- Process processor-affinity inspection and modification.
- Thread suspension and resumption.
- Thread register-context inspection.
- Thread stack inspection.
- Thread stack memory reading.

These operations use native Windows process and thread APIs.

Access to individual processes and threads remains subject to Windows security permissions and protected-process restrictions.

### 3. Process Memory Inspection

ProcessMonitor provides functionality for examining the virtual memory layout of running processes.

Implemented capabilities include:

- Virtual memory region enumeration.
- Memory region classification.
- Memory state and protection information.
- Memory type identification.
- Process memory inspection.
- Hexadecimal memory representation.
- Configurable memory display formatting.
- Thread stack memory inspection.

The memory inspection subsystem uses native Windows memory-querying APIs.

### 4. Windows Memory Acquisition and Forensics

The Rust memory subsystem supports Windows minidump acquisition and forensic processing.

Implemented capabilities include:

- Process memory acquisition through Windows `MiniDumpWriteDump`.
- Full-memory minidump generation.
- Memory dump validation.
- Minidump parsing.
- Acquisition metadata generation.
- SHA-256 evidence hashing.
- Acquisition manifest verification.
- Memory region inspection.
- ASCII string extraction.
- UTF-16LE string extraction.
- Streaming string extraction from memory images.
- Extraction manifest generation.
- Extraction verification.

Memory acquisition generates a `.dmp` file and an associated JSON acquisition manifest.

String extraction produces JSONL output and a corresponding extraction manifest.

Evidence hashing and verification provide mechanisms for checking the integrity of acquired artifacts.

### 5. Heap Inspection

ProcessMonitor includes native Windows process heap enumeration.

Implemented capabilities include:

- Process heap enumeration.
- Heap identification.
- Heap flag collection.
- Heap entry enumeration and classification.

Heap inspection provides additional visibility into the memory-management structures associated with a running process.

### 6. Static Executable Analysis and Disassembly

The Rust disassembler provides static analysis capabilities for Windows Portable Executable (PE) files.

Implemented capabilities include:

- PE executable parsing.
- x86 architecture identification.
- x86-64 architecture identification.
- Executable section identification.
- Instruction decoding through Capstone.
- Instruction address and byte inspection.
- Mnemonic and operand extraction.
- PE import enumeration.
- PE export enumeration.
- Import Address Table-based API call resolution.
- Ordinal-based import resolution.
- Internal direct-call identification.
- Internal call target and executable section identification.

The disassembler identifies imported API references and internal direct calls within executable sections.

This provides useful information for examining executable structure and understanding statically identifiable call relationships.

**Scope:** This is static executable analysis. It does not provide live execution tracing, runtime debugging, or dynamic behavioral analysis.

### 7. Network Inspection

ProcessMonitor collects network connection information associated with running processes.

Implemented capabilities include:

- TCP connection enumeration.
- UDP connection enumeration.
- Process-to-network-connection association.
- Network information within process inspection results.

This provides additional context when investigating the activity of individual processes.

## Architecture

ProcessMonitor separates the application interface from native Windows system operations.

Python is responsible for the application workflow and TUI, while Rust handles the underlying process, memory, and executable-analysis functionality.

```text
                         ProcessMonitor
                               |
                 +-------------+-------------+
                 |                           |
          Python Application             Rust Backend
                 |                           |
          Textual TUI                 Native Windows Engine
                 |                           |
          Rust Backend Bridge       +--------+---------+
                 |                  |        |         |
          JSON Request/Response   Process  Memory  Disassembler
                 |                  |        |         |
                 +------------------+--------+---------+
                                    |
                              Windows APIs
                                    |
                         Process and Memory Data
                                    |
                              Forensic Evidence
```

### Python Application Layer

Python provides:

- Textual terminal user interface.
- Application navigation and workflows.
- Process inspection screens.
- Memory inspection interface.
- Thread inspection interface.
- Heap inspection interface.
- Disassembly interface.
- Rust backend communication.
- JSON request and response handling.

### Rust Backend

Rust provides:

- Native Windows process enumeration.
- Process information collection.
- Process and thread management.
- Module and thread enumeration.
- Network connection collection.
- Process virtual memory inspection.
- Memory acquisition and forensic processing.
- Thread stack inspection.
- Heap enumeration.
- PE executable parsing.
- Static disassembly.
- API and internal-call resolution.

### Python and Rust Communication

Python communicates with the Rust executable through a JSON request/response interface.

The Python backend bridge is responsible for:

- Rust executable path configuration.
- JSON request serialization.
- Subprocess execution.
- Execution timeout handling.
- Process error handling.
- JSON response validation.

This architecture allows the interface and application workflow to remain in Python while delegating native Windows operations to Rust.

## Project Structure

```text
ProcessMonitor/
|
|-- acquisition/
|-- cli/
|-- collectors/
|-- config/
|-- core/
|-- data/
|-- database/
|-- evidence/
|-- monitoring/
|-- platform_support/
|
|-- rust_core/
|   |
|   |-- src/
|   |   |
|   |   |-- disassembler/
|   |   |-- memory/
|   |   |-- process/
|   |   |
|   |   |-- main.rs
|   |
|   |-- Cargo.toml
|   |-- Cargo.lock
|
|-- scripts/
|-- tests/
|
|-- visualization/
|   |
|   |-- tui/
|       |-- app.py
|
|-- .gitignore
|-- requirements.txt
|-- README.md
```

### Main Components

| Directory | Responsibility |
|---|---|
| `acquisition/` | Acquisition-related application functionality |
| `cli/` | Command-line application components |
| `collectors/` | Python-side collection and integration components |
| `config/` | Application configuration |
| `core/` | Core Python functionality and Rust backend bridge |
| `data/` | Application data |
| `database/` | Database functionality |
| `evidence/` | Forensic evidence storage |
| `monitoring/` | Monitoring functionality |
| `platform_support/` | Platform-specific functionality |
| `rust_core/` | Native Rust process, memory, and disassembly engine |
| `tests/` | Automated tests |
| `visualization/` | Textual terminal interface |

Some directories are retained for application organization and future development.

## Application Interface

ProcessMonitor uses a Textual-based terminal user interface.

The application provides an interactive environment for:

- Viewing system and process information.
- Browsing running processes.
- Inspecting individual processes.
- Examining modules and threads.
- Inspecting process heaps.
- Examining virtual memory regions.
- Acquiring memory dumps.
- Inspecting thread registers and stack memory.
- Viewing executable disassembly.
- Examining resolved API calls and internal calls.

The interface communicates with the Rust backend to execute native inspection and analysis operations.

## Memory Evidence

Memory acquisition produces forensic artifacts stored under:

```text
evidence/
    memory/
        process_<pid>_<timestamp>.dmp
        process_<pid>_<timestamp>.json
```

The acquisition manifest records metadata associated with the acquired memory evidence.

The forensic subsystem also supports string extraction and associated extraction manifests.

Evidence files may contain sensitive process data. They should be handled carefully and stored separately from the source repository.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application workflow and TUI |
| Rust | Native process and memory engine |
| Textual | Terminal user interface |
| Windows API | Native process, thread, memory, and networking operations |
| Serde / Serde JSON | Rust serialization and JSON communication |
| Goblin | Portable Executable parsing |
| Capstone | Instruction disassembly |
| SHA-256 | Evidence integrity verification |
| pytest | Python testing |
| Cargo | Rust building and testing |

## Requirements

- Windows 10 or Windows 11.
- Python 3.
- Rust toolchain.
- Cargo.
- Visual Studio C++ Build Tools or the required Windows MSVC build environment.
- Python dependencies specified in `requirements.txt`.

Administrator privileges are recommended for inspecting processes that require elevated access.

Some protected Windows processes remain inaccessible even when running as Administrator.

## Installation

Clone the repository:

```powershell
git clone <repository-url>
cd ProcessMonitor
```

Create a Python virtual environment:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install Python dependencies:

```powershell
pip install -r requirements.txt
```

Build the Rust backend:

```powershell
cd rust_core
cargo build
cd ..
```

## Running ProcessMonitor

From the project root:

```powershell
python -m visualization.tui.app
```

For broader process inspection, launch PowerShell or VS Code with Administrator privileges before starting the application.

The Rust backend executable is built under:

```text
rust_core/target/debug/rust_memory.exe
```

The `target/` directory is generated by Cargo and should not be committed to Git.

## Testing

### Python Tests

From the project root:

```powershell
python -m pytest
```

### Rust Formatting

From `rust_core/`:

```powershell
cargo fmt --check
```

### Rust Compilation

```powershell
cargo check
```

### Rust Tests

```powershell
cargo test
```

## Security and Access Limitations

Process inspection is governed by Windows security mechanisms.

Administrator privileges provide broader access than a standard user session, but they do not grant unrestricted access to every process.

Potential restrictions include:

- Protected processes.
- Protected Process Light (PPL).
- System security boundaries.
- Insufficient process or thread access rights.
- Processes that terminate during inspection.

ProcessMonitor reports inspection failures when Windows denies access or an operation cannot be completed.

It is intended as an inspection and forensic analysis tool, not as a mechanism for bypassing Windows security protections.

## Scope and Limitations

ProcessMonitor currently focuses on Windows process inspection, memory forensics, and static executable analysis.

The following capabilities are outside its current scope:

- ELF core dump analysis.
- Live runtime instruction tracing.
- Dynamic executable behavior analysis.
- Full runtime debugging.
- Continuous endpoint telemetry collection.
- Automated behavioral threat detection.
- EDR-style alert correlation and incident management.
- Centralized endpoint deployment and management.

Although ProcessMonitor provides several capabilities useful in security research and incident investigation, it is not currently a complete Endpoint Detection and Response (EDR) platform.

## Project Direction

ProcessMonitor is designed as a Windows process-inspection and forensic analysis application.

Its development combines Python application engineering, Rust systems programming, Windows internals, memory forensics, and static executable analysis.

A separate complementary dynamic-analysis application may extend this work through live memory inspection, runtime disassembly, debugging, and behavioral observation.

The two applications can eventually provide complementary static and dynamic investigation capabilities.

---

**Understand systems. Build reliable tools. Preserve evidence integrity.**