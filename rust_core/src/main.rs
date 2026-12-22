mod disassembler;
mod memory;
mod process;

use memory::extraction_manifest;
use memory::forensic;
use memory::hashing;
use memory::manifest;
use memory::memory_dumps;
use memory::process_memory::{
    ProcessMemoryRegion, ThreadStackInformation, ThreadStackMemory, query_process_memory,
    query_thread_stack, read_thread_stack,
};

use process::control::{
    get_process_affinity, resume_process, set_process_affinity, set_process_priority,
    suspend_process, terminate_process,
};
use process::enumeration::enumerate_processes;
use process::heaps::{ProcessHeap, ProcessHeapEntry, enumerate_heap_entries, enumerate_heaps};
use process::information::{ProcessInformation, get_process_information};
use process::modules::{ProcessModule, enumerate_modules};
use process::threads::{
    ProcessThread, ThreadRegisterContext, enumerate_threads, get_thread_context, resume_thread,
    suspend_thread,
};

use disassembler::api_resolver::{
    ResolvedApiCall, ResolvedInternalCall, resolve_api_calls, resolve_internal_calls,
};
use disassembler::instruction::AnalyzedInstruction;
use disassembler::pe_reader::{disassemble_pe_executable_with_base, read_pe_executable};

use std::fs::{self, OpenOptions};
use std::io::BufWriter;

use serde::{Deserialize, Serialize};
use std::io::{self, BufRead};
use std::path::Path;

use windows::Win32::Foundation::CloseHandle;
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::PWSTR;

use forensic::extraction_verifier::verify_extraction;
use forensic::memory_image::{AddressSpace, MemoryImageReader};
use forensic::minidump_reader::MinidumpReader;

#[derive(Debug, Deserialize)]
struct Request {
    action: String,
    pid: Option<u32>,
    thread_id: Option<u32>,
    heap_id: Option<u64>,
    priority: Option<String>,
    affinity_mask: Option<usize>,
    destination: Option<String>,
    address: Option<u64>,
    base_address: Option<u64>,
    length: Option<usize>,
    bytes_per_line: Option<usize>,
    min_length: Option<usize>,
}

#[derive(Debug, Serialize)]
struct MemoryRegionResponse {
    start_address: u64,
    size: u64,
    address_space: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<String>,
}

#[derive(Debug, Serialize)]
struct Response {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    executable_path: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    dump_path: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_path: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    output_path: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    strings_extracted: Option<usize>,

    #[serde(skip_serializing_if = "Option::is_none")]
    architecture: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    memory_regions: Option<usize>,

    #[serde(skip_serializing_if = "Option::is_none")]
    memory_region_details: Option<Vec<MemoryRegionResponse>>,
}

#[derive(Debug, Serialize)]
struct DisassemblyResponse {
    success: bool,
    action: String,
    message: String,
    image_base: u64,
    instruction_count: usize,
    instructions: Vec<AnalyzedInstruction>,
    internal_calls: Vec<ResolvedInternalCall>,
}

#[derive(Debug, Serialize)]
struct ApiResolutionResponse {
    success: bool,
    action: String,
    message: String,
    api_call_count: usize,
    api_calls: Vec<ResolvedApiCall>,
}

#[derive(Debug, Serialize)]
struct ProcessInformationResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    executable_path: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_information: Option<ProcessInformation>,
}

#[derive(Debug, Serialize)]
struct ProcessEnumerationResponse {
    success: bool,
    action: String,
    message: String,
    process_count: usize,
    processes: Vec<ProcessInformation>,
}

#[derive(Debug, Serialize)]
struct ProcessMemoryEnumerationResponse {
    success: bool,
    action: String,
    message: String,
    process_id: Option<u32>,
    region_count: usize,
    regions: Vec<ProcessMemoryRegion>,
}

#[derive(Debug, Serialize)]
struct ModuleEnumerationResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,

    module_count: usize,
    modules: Vec<ProcessModule>,
}

#[derive(Debug, Serialize)]
struct HeapEnumerationResponse {
    success: bool,
    action: String,
    message: String,
    process_id: Option<u32>,
    heap_count: usize,
    heaps: Vec<ProcessHeap>,
}

#[derive(Debug, Serialize)]
struct HeapEntryEnumerationResponse {
    success: bool,
    action: String,
    message: String,
    process_id: Option<u32>,
    heap_id: Option<u64>,
    entry_count: usize,
    entries: Vec<ProcessHeapEntry>,
}

#[derive(Debug, Serialize)]
struct ThreadEnumerationResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,

    thread_count: usize,
    threads: Vec<ProcessThread>,
}

#[derive(Debug, Serialize)]
struct ThreadContextResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    thread_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    registers: Option<ThreadRegisterContext>,
}

#[derive(Debug, Serialize)]
struct ThreadStackResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    thread_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    stack: Option<ThreadStackInformation>,
}

#[derive(Debug, Serialize)]
struct ThreadStackMemoryResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    thread_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    stack_memory: Option<ThreadStackMemory>,
}

#[derive(Debug, Serialize)]
struct ThreadControlResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    thread_id: Option<u32>,
}

#[derive(Debug, Serialize)]
struct ProcessControlResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,
}

#[derive(Debug, Serialize)]
struct ProcessAffinityResponse {
    success: bool,
    action: String,
    message: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<u32>,

    #[serde(skip_serializing_if = "Option::is_none")]
    process_affinity_mask: Option<usize>,

    #[serde(skip_serializing_if = "Option::is_none")]
    system_affinity_mask: Option<usize>,
}

fn main() {
    let stdin = io::stdin();
    let mut input = String::new();

    if let Err(error) = stdin.lock().read_line(&mut input) {
        send_response(Response {
            success: false,
            action: "unknown".to_string(),
            message: format!("Failed to read request: {error}"),
            process_id: None,
            executable_path: None,
            dump_path: None,
            sha256: None,
            manifest_path: None,
            output_path: None,
            strings_extracted: None,
            architecture: None,
            memory_regions: None,
            memory_region_details: None,
        });
        return;
    }

    match serde_json::from_str::<Request>(&input) {
        Ok(request) => {
            if request.action == "disassemble_executable" {
                let result = (|| -> Result<
        (u64, Vec<AnalyzedInstruction>, Vec<ResolvedInternalCall>),
        String,
    > {
        let path = request
            .destination
            .as_deref()
            .ok_or_else(|| "Missing required field: destination".to_string())?;

        let executable = read_pe_executable(Path::new(path))?;

        let image_base = request.base_address.unwrap_or(executable.image_base);

        let instructions =
            disassemble_pe_executable_with_base(Path::new(path), Some(image_base))?;

        let api_calls = resolve_api_calls(
            &instructions,
            &executable.imports,
            executable.architecture,
            image_base,
        )?;

        let internal_calls = resolve_internal_calls(
            &instructions,
            &executable.sections,
            executable.architecture,
            image_base,
        )?;

        let api_calls_by_address: std::collections::HashMap<u64, ResolvedApiCall> =
            api_calls
                .into_iter()
                .map(|call| (call.instruction_address, call))
                .collect();

        let analyzed_instructions = instructions
            .into_iter()
            .map(|instruction| {
                let api_call = api_calls_by_address
                    .get(&instruction.address)
                    .cloned();

                AnalyzedInstruction {
                    address: instruction.address,
                    size: instruction.size,
                    bytes: instruction.bytes,
                    mnemonic: instruction.mnemonic,
                    operands: instruction.operands,
                    api_call,
                }
            })
            .collect();

        Ok((image_base, analyzed_instructions, internal_calls))
    })();

                let response = match result {
                    Ok((image_base, instructions, internal_calls)) => {
                        let instruction_count = instructions.len();

                        DisassemblyResponse {
                success: true,
                action: "disassemble_executable".to_string(),
                message: "Executable disassembled, API calls and internal calls resolved successfully"
                    .to_string(),
                image_base,
                instruction_count,
                instructions,
                internal_calls,
            }
                    }

                    Err(error) => DisassemblyResponse {
                        success: false,
                        action: "disassemble_executable".to_string(),
                        message: error,
                        image_base: 0,
                        instruction_count: 0,
                        instructions: Vec::new(),
                        internal_calls: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize disassembly response")
                );

                return;
            }

            if request.action == "resolve_api_calls" {
                let result = (|| -> Result<Vec<ResolvedApiCall>, String> {
                    let path = request
                        .destination
                        .as_deref()
                        .ok_or_else(|| "Missing required field: destination".to_string())?;

                    let executable = read_pe_executable(Path::new(path))?;

                    let image_base = request.base_address.unwrap_or(executable.image_base);

                    let instructions =
                        disassemble_pe_executable_with_base(Path::new(path), Some(image_base))?;

                    resolve_api_calls(
                        &instructions,
                        &executable.imports,
                        executable.architecture,
                        image_base,
                    )
                })();

                let response = match result {
                    Ok(api_calls) => {
                        let api_call_count = api_calls.len();

                        ApiResolutionResponse {
                            success: true,
                            action: "resolve_api_calls".to_string(),
                            message: "API calls resolved successfully".to_string(),
                            api_call_count,
                            api_calls,
                        }
                    }

                    Err(error) => ApiResolutionResponse {
                        success: false,
                        action: "resolve_api_calls".to_string(),
                        message: error,
                        api_call_count: 0,
                        api_calls: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize API resolution response")
                );

                return;
            }

            if request.action == "enumerate_processes" {
                let response = match enumerate_processes() {
                    Ok(processes) => {
                        let process_count = processes.len();

                        ProcessEnumerationResponse {
                            success: true,
                            action: "enumerate_processes".to_string(),
                            message: "Processes enumerated successfully".to_string(),
                            process_count,
                            processes,
                        }
                    }

                    Err(error) => ProcessEnumerationResponse {
                        success: false,
                        action: "enumerate_processes".to_string(),
                        message: error,
                        process_count: 0,
                        processes: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize process enumeration response")
                );

                return;
            }
            if request.action == "enumerate_modules" {
                let response = match request.pid {
                    Some(pid) => match enumerate_modules(pid) {
                        Ok(modules) => {
                            let module_count = modules.len();

                            ModuleEnumerationResponse {
                                success: true,
                                action: "enumerate_modules".to_string(),
                                message: "Process modules retrieved successfully".to_string(),
                                process_id: Some(pid),
                                module_count,
                                modules,
                            }
                        }

                        Err(error) => ModuleEnumerationResponse {
                            success: false,
                            action: "enumerate_modules".to_string(),
                            message: error,
                            process_id: Some(pid),
                            module_count: 0,
                            modules: Vec::new(),
                        },
                    },

                    None => ModuleEnumerationResponse {
                        success: false,
                        action: "enumerate_modules".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        module_count: 0,
                        modules: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize module enumeration response")
                );

                return;
            }

            if request.action == "enumerate_heaps" {
                let response = match request.pid {
                    Some(pid) => match enumerate_heaps(pid) {
                        Ok(heaps) => {
                            let heap_count = heaps.len();

                            HeapEnumerationResponse {
                                success: true,
                                action: "enumerate_heaps".to_string(),
                                message: "Process heaps retrieved successfully".to_string(),
                                process_id: Some(pid),
                                heap_count,
                                heaps,
                            }
                        }

                        Err(error) => HeapEnumerationResponse {
                            success: false,
                            action: "enumerate_heaps".to_string(),
                            message: error,
                            process_id: Some(pid),
                            heap_count: 0,
                            heaps: Vec::new(),
                        },
                    },

                    None => HeapEnumerationResponse {
                        success: false,
                        action: "enumerate_heaps".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        heap_count: 0,
                        heaps: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize heap enumeration response")
                );

                return;
            }

            if request.action == "enumerate_heap_entries" {
                let response = match (request.pid, request.heap_id) {
                    (Some(pid), Some(heap_id)) => match enumerate_heap_entries(pid, heap_id) {
                        Ok(entries) => {
                            let entry_count = entries.len();

                            HeapEntryEnumerationResponse {
                                success: true,
                                action: "enumerate_heap_entries".to_string(),
                                message: "Heap entries retrieved successfully".to_string(),
                                process_id: Some(pid),
                                heap_id: Some(heap_id),
                                entry_count,
                                entries,
                            }
                        }

                        Err(error) => HeapEntryEnumerationResponse {
                            success: false,
                            action: "enumerate_heap_entries".to_string(),
                            message: error,
                            process_id: Some(pid),
                            heap_id: Some(heap_id),
                            entry_count: 0,
                            entries: Vec::new(),
                        },
                    },

                    (None, _) => HeapEntryEnumerationResponse {
                        success: false,
                        action: "enumerate_heap_entries".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        heap_id: request.heap_id,
                        entry_count: 0,
                        entries: Vec::new(),
                    },

                    (_, None) => HeapEntryEnumerationResponse {
                        success: false,
                        action: "enumerate_heap_entries".to_string(),
                        message: "Missing required field: heap_id".to_string(),
                        process_id: request.pid,
                        heap_id: None,
                        entry_count: 0,
                        entries: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize heap entry response")
                );

                return;
            }

            if request.action == "enumerate_threads" {
                let response = match request.pid {
                    Some(pid) => match enumerate_threads(pid) {
                        Ok(threads) => {
                            let thread_count = threads.len();

                            ThreadEnumerationResponse {
                                success: true,
                                action: "enumerate_threads".to_string(),
                                message: "Process threads retrieved successfully".to_string(),
                                process_id: Some(pid),
                                thread_count,
                                threads,
                            }
                        }

                        Err(error) => ThreadEnumerationResponse {
                            success: false,
                            action: "enumerate_threads".to_string(),
                            message: error,
                            process_id: Some(pid),
                            thread_count: 0,
                            threads: Vec::new(),
                        },
                    },

                    None => ThreadEnumerationResponse {
                        success: false,
                        action: "enumerate_threads".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        thread_count: 0,
                        threads: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize thread enumeration response")
                );

                return;
            }

            if request.action == "get_thread_context" {
                let response = match request.thread_id {
                    Some(thread_id) => match get_thread_context(thread_id) {
                        Ok(registers) => ThreadContextResponse {
                            success: true,
                            action: "get_thread_context".to_string(),
                            message: "Thread registers retrieved successfully".to_string(),
                            thread_id: Some(thread_id),
                            registers: Some(registers),
                        },

                        Err(error) => ThreadContextResponse {
                            success: false,
                            action: "get_thread_context".to_string(),
                            message: error,
                            thread_id: Some(thread_id),
                            registers: None,
                        },
                    },

                    None => ThreadContextResponse {
                        success: false,
                        action: "get_thread_context".to_string(),
                        message: "Missing required field: thread_id".to_string(),
                        thread_id: None,
                        registers: None,
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize thread context response")
                );

                return;
            }

            if request.action == "inspect_thread_stack" {
                let response = match (request.pid, request.thread_id) {
                    (Some(pid), Some(thread_id)) => match get_thread_context(thread_id) {
                        Ok(registers) => match query_thread_stack(pid, thread_id, registers.rsp) {
                            Ok(stack) => ThreadStackResponse {
                                success: true,
                                action: "inspect_thread_stack".to_string(),
                                message: "Thread stack boundaries retrieved successfully"
                                    .to_string(),
                                process_id: Some(pid),
                                thread_id: Some(thread_id),
                                stack: Some(stack),
                            },

                            Err(error) => ThreadStackResponse {
                                success: false,
                                action: "inspect_thread_stack".to_string(),
                                message: error,
                                process_id: Some(pid),
                                thread_id: Some(thread_id),
                                stack: None,
                            },
                        },

                        Err(error) => ThreadStackResponse {
                            success: false,
                            action: "inspect_thread_stack".to_string(),
                            message: error,
                            process_id: Some(pid),
                            thread_id: Some(thread_id),
                            stack: None,
                        },
                    },

                    (None, _) => ThreadStackResponse {
                        success: false,
                        action: "inspect_thread_stack".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        thread_id: request.thread_id,
                        stack: None,
                    },

                    (_, None) => ThreadStackResponse {
                        success: false,
                        action: "inspect_thread_stack".to_string(),
                        message: "Missing required field: thread_id".to_string(),
                        process_id: request.pid,
                        thread_id: None,
                        stack: None,
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize thread stack response")
                );

                return;
            }

            if request.action == "read_thread_stack" {
                let response = match (request.pid, request.thread_id) {
                    (Some(pid), Some(thread_id)) => {
                        match suspend_thread(thread_id) {
                            Ok(()) => {
                                // Keep the outer suspension active while collecting
                                // registers, stack boundaries, and stack bytes.
                                let operation_result = (|| -> Result<ThreadStackMemory, String> {
                                    let registers = get_thread_context(thread_id)?;

                                    let stack = query_thread_stack(pid, thread_id, registers.rsp)?;

                                    read_thread_stack(pid, &stack, 256)
                                })();

                                // Always release the outer suspension.
                                let resume_result = resume_thread(thread_id);

                                match (operation_result, resume_result) {
                        (Ok(stack_memory), Ok(())) => ThreadStackMemoryResponse {
                            success: true,
                            action: "read_thread_stack".to_string(),
                            message: "Consistent thread stack snapshot retrieved successfully"
                                .to_string(),
                            process_id: Some(pid),
                            thread_id: Some(thread_id),
                            stack_memory: Some(stack_memory),
                        },

                        (Err(error), Ok(())) => ThreadStackMemoryResponse {
                            success: false,
                            action: "read_thread_stack".to_string(),
                            message: error,
                            process_id: Some(pid),
                            thread_id: Some(thread_id),
                            stack_memory: None,
                        },

                        (Ok(_), Err(error)) => ThreadStackMemoryResponse {
                            success: false,
                            action: "read_thread_stack".to_string(),
                            message: format!(
                                "Stack snapshot retrieved, but thread could not be resumed: {error}"
                            ),
                            process_id: Some(pid),
                            thread_id: Some(thread_id),
                            stack_memory: None,
                        },

                        (Err(operation_error), Err(resume_error)) => {
                            ThreadStackMemoryResponse {
                                success: false,
                                action: "read_thread_stack".to_string(),
                                message: format!(
                                    "{operation_error}. Additionally, thread could not be resumed: {resume_error}"
                                ),
                                process_id: Some(pid),
                                thread_id: Some(thread_id),
                                stack_memory: None,
                            }
                        }
                    }
                            }

                            Err(error) => ThreadStackMemoryResponse {
                                success: false,
                                action: "read_thread_stack".to_string(),
                                message: error,
                                process_id: Some(pid),
                                thread_id: Some(thread_id),
                                stack_memory: None,
                            },
                        }
                    }

                    (None, _) => ThreadStackMemoryResponse {
                        success: false,
                        action: "read_thread_stack".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        thread_id: request.thread_id,
                        stack_memory: None,
                    },

                    (_, None) => ThreadStackMemoryResponse {
                        success: false,
                        action: "read_thread_stack".to_string(),
                        message: "Missing required field: thread_id".to_string(),
                        process_id: request.pid,
                        thread_id: None,
                        stack_memory: None,
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize thread stack memory response")
                );

                return;
            }

            if request.action == "query_process_memory" {
                let response = match request.pid {
                    Some(pid) => match query_process_memory(pid) {
                        Ok(regions) => {
                            let region_count = regions.len();

                            ProcessMemoryEnumerationResponse {
                                success: true,
                                action: "query_process_memory".to_string(),
                                message: "Process memory regions retrieved successfully"
                                    .to_string(),
                                process_id: Some(pid),
                                region_count,
                                regions,
                            }
                        }

                        Err(error) => ProcessMemoryEnumerationResponse {
                            success: false,
                            action: "query_process_memory".to_string(),
                            message: error,
                            process_id: Some(pid),
                            region_count: 0,
                            regions: Vec::new(),
                        },
                    },

                    None => ProcessMemoryEnumerationResponse {
                        success: false,
                        action: "query_process_memory".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        region_count: 0,
                        regions: Vec::new(),
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize process memory response")
                );

                return;
            }
            if request.action == "suspend_thread" || request.action == "resume_thread" {
                let action = request.action.as_str();

                let response = match request.thread_id {
                    Some(thread_id) => {
                        let result = match action {
                            "suspend_thread" => suspend_thread(thread_id),
                            "resume_thread" => resume_thread(thread_id),
                            _ => unreachable!(),
                        };

                        match result {
                            Ok(()) => ThreadControlResponse {
                                success: true,
                                action: action.to_string(),
                                message: match action {
                                    "suspend_thread" => "Thread suspended successfully",
                                    "resume_thread" => "Thread resumed successfully",
                                    _ => unreachable!(),
                                }
                                .to_string(),
                                thread_id: Some(thread_id),
                            },

                            Err(error) => ThreadControlResponse {
                                success: false,
                                action: action.to_string(),
                                message: error,
                                thread_id: Some(thread_id),
                            },
                        }
                    }

                    None => ThreadControlResponse {
                        success: false,
                        action: action.to_string(),
                        message: "Missing required field: thread_id".to_string(),
                        thread_id: None,
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize thread control response")
                );

                return;
            }

            if request.action == "get_process_affinity" {
                let response = match request.pid {
                    Some(pid) => match get_process_affinity(pid) {
                        Ok((process_mask, system_mask)) => ProcessAffinityResponse {
                            success: true,
                            action: request.action.clone(),
                            message: "Process affinity retrieved successfully".to_string(),
                            process_id: Some(pid),
                            process_affinity_mask: Some(process_mask),
                            system_affinity_mask: Some(system_mask),
                        },

                        Err(error) => ProcessAffinityResponse {
                            success: false,
                            action: request.action.clone(),
                            message: error,
                            process_id: Some(pid),
                            process_affinity_mask: None,
                            system_affinity_mask: None,
                        },
                    },

                    None => ProcessAffinityResponse {
                        success: false,
                        action: request.action.clone(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        process_affinity_mask: None,
                        system_affinity_mask: None,
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize process affinity response")
                );

                return;
            }

            if request.action == "suspend_process"
                || request.action == "resume_process"
                || request.action == "terminate_process"
                || request.action == "set_process_priority"
                || request.action == "set_process_affinity"
            {
                let action = request.action.as_str();

                let response = match request.pid {
                    Some(pid) => {
                        let result = match action {
                            "suspend_process" => suspend_process(pid),
                            "resume_process" => resume_process(pid),
                            "terminate_process" => terminate_process(pid),
                            "set_process_priority" => match request.priority.as_deref() {
                                Some(priority) => set_process_priority(pid, priority),
                                None => Err("Missing required field: priority".to_string()),
                            },
                            "set_process_affinity" => match request.affinity_mask {
                                Some(mask) => set_process_affinity(pid, mask),
                                None => Err("Missing required field: affinity_mask".to_string()),
                            },
                            _ => unreachable!(),
                        };

                        match result {
                            Ok(()) => ProcessControlResponse {
                                success: true,
                                action: action.to_string(),
                                message: match action {
                                    "suspend_process" => "Process suspended successfully",
                                    "resume_process" => "Process resumed successfully",
                                    "terminate_process" => {
                                        "Process termination initiated successfully"
                                    }
                                    "set_process_priority" => {
                                        "Process priority updated successfully"
                                    }
                                    "set_process_affinity" => {
                                        "Process affinity updated successfully"
                                    }
                                    _ => unreachable!(),
                                }
                                .to_string(),
                                process_id: Some(pid),
                            },

                            Err(error) => ProcessControlResponse {
                                success: false,
                                action: action.to_string(),
                                message: error,
                                process_id: Some(pid),
                            },
                        }
                    }

                    None => ProcessControlResponse {
                        success: false,
                        action: action.to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize process control response")
                );

                return;
            }

            if request.action == "process_info" {
                let response = match request.pid {
                    Some(pid) => match get_process_information(pid) {
                        Ok(information) => ProcessInformationResponse {
                            success: true,
                            action: "process_info".to_string(),
                            message: "Process information retrieved successfully".to_string(),
                            process_id: Some(information.pid),
                            executable_path: information.executable_path.clone(),
                            process_information: Some(information),
                        },

                        Err(error) => ProcessInformationResponse {
                            success: false,
                            action: "process_info".to_string(),
                            message: error,
                            process_id: Some(pid),
                            executable_path: None,
                            process_information: None,
                        },
                    },

                    None => ProcessInformationResponse {
                        success: false,
                        action: "process_info".to_string(),
                        message: "Missing required field: pid".to_string(),
                        process_id: None,
                        executable_path: None,
                        process_information: None,
                    },
                };

                println!(
                    "{}",
                    serde_json::to_string(&response)
                        .expect("Failed to serialize process information response")
                );

                return;
            }
            let response = match request.action.as_str() {
                "ping" => Response {
                    success: true,
                    action: "ping".to_string(),
                    message: "Rust memory service is ready".to_string(),
                    process_id: None,
                    executable_path: None,
                    dump_path: None,
                    sha256: None,
                    manifest_path: None,
                    output_path: None,
                    strings_extracted: None,
                    architecture: None,
                    memory_regions: None,
                    memory_region_details: None,
                },

                "acquire_memory" => match (request.pid, request.destination) {
                    (Some(pid), Some(destination)) => acquire_memory(pid, &destination),

                    (None, _) => error_response("acquire_memory", "Missing required field: pid"),

                    (_, None) => {
                        error_response("acquire_memory", "Missing required field: destination")
                    }
                },
                "list_memory_regions" => match request.destination.as_deref() {
                    Some(path) => list_memory_regions(path),
                    None => {
                        error_response("list_memory_regions", "Missing required field: destination")
                    }
                },
                "inspect_memory" => {
                    match (
                        request.destination.as_deref(),
                        request.address,
                        request.length,
                    ) {
                        (Some(path), Some(address), Some(length)) => inspect_memory(
                            path,
                            address,
                            length,
                            request.bytes_per_line.unwrap_or(16),
                        ),

                        (None, _, _) => {
                            error_response("inspect_memory", "Missing required field: destination")
                        }

                        (_, None, _) => {
                            error_response("inspect_memory", "Missing required field: address")
                        }

                        (_, _, None) => {
                            error_response("inspect_memory", "Missing required field: length")
                        }
                    }
                }

                "extract_strings" => match request.destination.as_deref() {
                    Some(path) => extract_strings(path, request.min_length.unwrap_or(4)),
                    None => {
                        error_response("extract_strings", "Missing required field: destination")
                    }
                },

                "verify_extraction" => match request.destination.as_deref() {
                    Some(path) => match verify_extraction(Path::new(path)) {
                        Ok(result) => Response {
                            success: true,
                            action: "verify_extraction".to_string(),
                            message: format!(
                                "Extraction verification successful\n\
                 Source size: {} bytes\n\
                 Output size: {} bytes\n\
                 Verified strings: {}",
                                result.source_size_bytes,
                                result.output_size_bytes,
                                result.strings_verified,
                            ),
                            process_id: None,
                            executable_path: None,
                            sha256: None,
                            dump_path: None,
                            manifest_path: Some(path.to_string()),
                            output_path: None,
                            strings_extracted: None,
                            architecture: None,
                            memory_regions: None,
                            memory_region_details: None,
                        },

                        Err(error) => error_response("verify_extraction", &error),
                    },

                    None => {
                        error_response("verify_extraction", "Missing required field: destination")
                    }
                },
                "verify_acquisition" => match request.destination.as_deref() {
                    Some(path) => match manifest::verify_manifest(Path::new(path)) {
                        Ok(()) => Response {
                            success: true,
                            action: "verify_acquisition".to_string(),
                            message: "Acquisition manifest verification successful".to_string(),
                            process_id: None,
                            executable_path: None,
                            dump_path: None,
                            sha256: None,
                            manifest_path: Some(path.to_string()),
                            output_path: None,
                            strings_extracted: None,
                            architecture: None,
                            memory_regions: None,
                            memory_region_details: None,
                        },

                        Err(error) => error_response("verify_acquisition", &error),
                    },

                    None => {
                        error_response("verify_acquisition", "Missing required field: destination")
                    }
                },
                "hash_file" => match request.destination.as_deref() {
                    Some(path) => match hashing::calculate_sha256(Path::new(path)) {
                        Ok(hash) => Response {
                            success: true,
                            action: "hash_file".to_string(),
                            message: "SHA-256 calculated successfully".to_string(),
                            process_id: None,
                            executable_path: None,
                            dump_path: Some(path.to_string()),
                            sha256: Some(hash),
                            manifest_path: None,
                            output_path: None,
                            strings_extracted: None,
                            architecture: None,
                            memory_regions: None,
                            memory_region_details: None,
                        },

                        Err(error) => error_response("hash_file", &error),
                    },

                    None => error_response("hash_file", "Missing required field: destination"),
                },

                _ => error_response(&request.action, "Unsupported action"),
            };

            send_response(response);
        }

        Err(error) => send_response(Response {
            success: false,
            action: "unknown".to_string(),
            message: format!("Invalid JSON request: {error}"),
            process_id: None,
            executable_path: None,
            dump_path: None,
            sha256: None,
            manifest_path: None,
            output_path: None,
            strings_extracted: None,
            architecture: None,
            memory_regions: None,
            memory_region_details: None,
        }),
    }
}

fn acquire_memory(pid: u32, destination: &str) -> Response {
    let dump_path = Path::new(destination);

    // Capture process information before acquisition.
    let executable_path = match get_process_path(pid) {
        Ok(path) => path,
        Err(error) => {
            return error_response("acquire_memory", &error);
        }
    };

    // Create the full memory dump.
    if let Err(error) = memory_dumps::write_full_memory_dump(pid, dump_path) {
        return error_response("acquire_memory", &error);
    }

    // Calculate the dump's SHA-256 hash.
    let sha256 = match hashing::calculate_sha256(dump_path) {
        Ok(hash) => hash,

        Err(error) => {
            return cleanup_failed_acquisition(dump_path, &error);
        }
    };

    // Generate the acquisition manifest.
    let manifest_path =
        match manifest::write_manifest(dump_path, pid, executable_path.clone(), sha256.clone()) {
            Ok(path) => path,

            Err(error) => {
                return cleanup_failed_acquisition(dump_path, &error);
            }
        };

    Response {
        success: true,
        action: "acquire_memory".to_string(),
        message: "Memory dump, SHA-256 hash, and acquisition manifest created successfully"
            .to_string(),
        process_id: Some(pid),
        executable_path: Some(executable_path),
        dump_path: Some(dump_path.to_string_lossy().into_owned()),
        sha256: Some(sha256),
        manifest_path: Some(manifest_path.to_string_lossy().into_owned()),
        output_path: None,
        strings_extracted: None,
        architecture: None,
        memory_regions: None,
        memory_region_details: None,
    }
}

fn inspect_memory(
    destination: &str,
    address: u64,
    length: usize,
    bytes_per_line: usize,
) -> Response {
    const MAX_INSPECTION_BYTES: usize = 4096;

    if length == 0 {
        return error_response(
            "inspect_memory",
            "Inspection length must be greater than zero",
        );
    }

    if length > MAX_INSPECTION_BYTES {
        return error_response(
            "inspect_memory",
            "Inspection length cannot exceed 4096 bytes",
        );
    }

    if bytes_per_line == 0 || bytes_per_line > 64 {
        return error_response("inspect_memory", "Bytes per line must be between 1 and 64");
    }

    let reader = match MinidumpReader::open(destination) {
        Ok(reader) => reader,
        Err(error) => return error_response("inspect_memory", &error),
    };

    let regions = match reader.memory_regions() {
        Ok(regions) => regions,
        Err(error) => return error_response("inspect_memory", &error),
    };

    let bytes = match reader.read_memory(address, length, AddressSpace::Virtual) {
        Ok(bytes) => bytes,
        Err(error) => return error_response("inspect_memory", &error),
    };

    let formatted = match forensic::memory_viewer::format_hex_ascii(address, &bytes, bytes_per_line)
    {
        Ok(output) => output,
        Err(error) => return error_response("inspect_memory", &error),
    };

    let architecture = reader.metadata().architecture.clone();

    let region_details: Vec<MemoryRegionResponse> = regions
        .iter()
        .map(|region| MemoryRegionResponse {
            start_address: region.start_address,
            size: region.size,
            address_space: match region.address_space {
                AddressSpace::Virtual => "virtual".to_string(),
                AddressSpace::Physical => "physical".to_string(),
            },
            permissions: region.permissions.clone(),
        })
        .collect();

    Response {
        success: true,
        action: "inspect_memory".to_string(),
        message: format!(
            "Memory inspection successful\n\
             File: {destination}\n\
             Address: 0x{address:016X}\n\
             Bytes read: {}\n\
             Captured memory regions: {}\n\n\
             {formatted}",
            bytes.len(),
            regions.len(),
        ),
        process_id: None,
        executable_path: None,
        dump_path: Some(destination.to_string()),
        sha256: None,
        manifest_path: None,
        output_path: None,
        strings_extracted: None,
        architecture,
        memory_regions: Some(regions.len()),
        memory_region_details: Some(region_details),
    }
}

fn list_memory_regions(destination: &str) -> Response {
    let reader = match MinidumpReader::open(destination) {
        Ok(reader) => reader,
        Err(error) => return error_response("list_memory_regions", &error),
    };

    let regions = match reader.memory_regions() {
        Ok(regions) => regions,
        Err(error) => return error_response("list_memory_regions", &error),
    };

    let region_details: Vec<MemoryRegionResponse> = regions
        .iter()
        .map(|region| MemoryRegionResponse {
            start_address: region.start_address,
            size: region.size,
            address_space: match region.address_space {
                AddressSpace::Virtual => "virtual".to_string(),
                AddressSpace::Physical => "physical".to_string(),
            },
            permissions: region.permissions.clone(),
        })
        .collect();

    Response {
        success: true,
        action: "list_memory_regions".to_string(),
        message: format!(
            "Memory regions retrieved successfully\n\
             File: {destination}\n\
             Total regions: {}",
            regions.len(),
        ),
        process_id: None,
        executable_path: None,
        dump_path: Some(destination.to_string()),
        sha256: None,
        manifest_path: None,
        output_path: None,
        strings_extracted: None,
        architecture: reader.metadata().architecture.clone(),
        memory_regions: Some(regions.len()),
        memory_region_details: Some(region_details),
    }
}

fn extract_strings(destination: &str, min_length: usize) -> Response {
    if min_length == 0 {
        return error_response(
            "extract_strings",
            "Minimum string length must be greater than zero",
        );
    }

    let reader = match MinidumpReader::open(destination) {
        Ok(reader) => reader,
        Err(error) => return error_response("extract_strings", &error),
    };

    let source_path = Path::new(destination);
    let output_path = source_path.with_extension(format!("strings-min-{min_length}.jsonl"));

    let file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&output_path)
    {
        Ok(file) => file,
        Err(error) => {
            return error_response(
                "extract_strings",
                &format!(
                    "Could not create output file {}: {}",
                    output_path.display(),
                    error
                ),
            );
        }
    };

    let mut writer = BufWriter::new(file);

    let total_count = match forensic::string_extractor::write_strings_from_image(
        &reader,
        min_length,
        &mut writer,
    ) {
        Ok(count) => count,
        Err(error) => {
            drop(writer);
            let _ = fs::remove_file(&output_path);
            return error_response("extract_strings", &error);
        }
    };

    if let Err(error) = writer.get_ref().sync_all() {
        drop(writer);
        let _ = fs::remove_file(&output_path);

        return error_response(
            "extract_strings",
            &format!("Could not synchronize output file: {error}"),
        );
    }

    drop(writer);

    // Hash the original memory image.
    let source_sha256 = match hashing::calculate_sha256(source_path) {
        Ok(hash) => hash,
        Err(error) => {
            return error_response(
                "extract_strings",
                &format!(
                    "Extraction completed, but source hashing failed. Output preserved at {}. Error: {error}",
                    output_path.display()
                ),
            );
        }
    };

    // Hash the completed JSONL output.
    let output_sha256 = match hashing::calculate_sha256(&output_path) {
        Ok(hash) => hash,
        Err(error) => {
            return error_response(
                "extract_strings",
                &format!(
                    "Extraction completed, but output hashing failed. Output preserved at {}. Error: {error}",
                    output_path.display()
                ),
            );
        }
    };

    // Create the extraction manifest.
    let manifest_path = match extraction_manifest::write_extraction_manifest(
        source_path,
        &output_path,
        source_sha256,
        output_sha256.clone(),
        min_length,
        total_count,
    ) {
        Ok(path) => path,
        Err(error) => {
            return error_response(
                "extract_strings",
                &format!(
                    "Extraction completed, but manifest creation failed. Output preserved at {}. Error: {error}",
                    output_path.display()
                ),
            );
        }
    };

    let architecture = reader.metadata().architecture.clone();

    Response {
        success: true,
        action: "extract_strings".to_string(),
        message: format!(
            "Memory string extraction successful\n\
             File: {destination}\n\
             Output: {}\n\
             Manifest: {}\n\
             Minimum string length: {min_length}\n\
             Total strings extracted: {total_count}\n\
             Output format: JSONL",
            output_path.display(),
            manifest_path.display()
        ),
        process_id: None,
        executable_path: None,
        dump_path: Some(destination.to_string()),
        sha256: Some(output_sha256),
        manifest_path: Some(manifest_path.to_string_lossy().into_owned()),
        output_path: Some(output_path.to_string_lossy().into_owned()),
        strings_extracted: Some(total_count),
        architecture,
        memory_regions: None,
        memory_region_details: None,
    }
}

fn cleanup_failed_acquisition(dump_path: &Path, original_error: &str) -> Response {
    match std::fs::remove_file(dump_path) {
        Ok(()) => error_response(
            "acquire_memory",
            &format!("Acquisition failed: {original_error}. Incomplete dump removed."),
        ),

        Err(cleanup_error) => error_response(
            "acquire_memory",
            &format!(
                "Acquisition failed: {original_error}. Could not remove incomplete dump: {cleanup_error}"
            ),
        ),
    }
}

fn get_process_path(pid: u32) -> Result<String, String> {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|error| format!("Could not open process {pid}: {error}"))?;

    let mut buffer = vec![0u16; 32768];
    let mut size = buffer.len() as u32;

    let query_result = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
    };

    let close_result = unsafe { CloseHandle(process) };

    query_result
        .map_err(|error| format!("Could not retrieve executable path for PID {pid}: {error}"))?;

    close_result
        .map_err(|error| format!("Could not close process handle for PID {pid}: {error}"))?;

    String::from_utf16(&buffer[..size as usize])
        .map_err(|error| format!("Invalid executable path encoding: {error}"))
}

fn error_response(action: &str, message: &str) -> Response {
    Response {
        success: false,
        action: action.to_string(),
        message: message.to_string(),
        process_id: None,
        executable_path: None,
        dump_path: None,
        sha256: None,
        manifest_path: None,
        output_path: None,
        strings_extracted: None,
        architecture: None,
        memory_regions: None,
        memory_region_details: None,
    }
}

fn send_response(response: Response) {
    println!(
        "{}",
        serde_json::to_string(&response).expect("Failed to serialize response")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_serializes_memory_region_details() {
        let response = Response {
            success: true,
            action: "inspect_memory".to_string(),
            message: "Memory inspection successful".to_string(),
            process_id: None,
            executable_path: None,
            dump_path: Some("test.dmp".to_string()),
            sha256: None,
            manifest_path: None,
            output_path: None,
            strings_extracted: None,
            architecture: Some("x86_64".to_string()),
            memory_regions: Some(1),
            memory_region_details: Some(vec![MemoryRegionResponse {
                start_address: 0x1000,
                size: 4096,
                address_space: "virtual".to_string(),
                permissions: None,
            }]),
        };

        let json = serde_json::to_value(response).unwrap();

        assert_eq!(json["memory_regions"], 1);
        assert_eq!(json["memory_region_details"][0]["start_address"], 0x1000);
        assert_eq!(json["memory_region_details"][0]["size"], 4096);
        assert_eq!(json["memory_region_details"][0]["address_space"], "virtual");
        assert!(
            json["memory_region_details"][0]
                .get("permissions")
                .is_none()
        );
    }
    #[test]
    fn list_memory_regions_returns_region_details() {
        let response =
            list_memory_regions("../evidence/memory/process_1064_20261112_234810_b5b4e498.dmp");

        assert!(response.success);
        assert_eq!(response.action, "list_memory_regions");
        assert_eq!(response.memory_regions, Some(290));

        let regions = response.memory_region_details.unwrap();

        assert_eq!(regions.len(), 290);
        assert_eq!(regions[0].address_space, "virtual");
        assert!(regions[0].size > 0);
    }

    #[test]
    fn list_memory_regions_rejects_missing_dump() {
        let response = list_memory_regions("nonexistent.dmp");

        assert!(!response.success);
        assert_eq!(response.action, "list_memory_regions");
        assert!(response.memory_region_details.is_none());
    }
}
