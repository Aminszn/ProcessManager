use capstone::arch::x86::X86OperandType;
use capstone::prelude::*;
use serde::Serialize;

use super::architecture::Architecture;
use super::instruction::Instruction;
use super::pe_reader::{ExecutableSection, ImportedFunction};

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedApiCall {
    pub instruction_address: u64,
    pub instruction: String,
    pub target_address: u64,
    pub dll: String,
    pub function: Option<String>,
    pub ordinal: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolvedInternalCall {
    pub instruction_address: u64,
    pub instruction: String,
    pub target_address: u64,
    pub target_rva: u64,
    pub section: String,
}

/// Resolves indirect API calls through the PE Import Address Table.
///
/// `image_base` must be the same image base used when disassembling
/// the instructions: either the preferred base or the actual loaded base.
pub fn resolve_api_calls(
    instructions: &[Instruction],
    imports: &[ImportedFunction],
    architecture: Architecture,
    image_base: u64,
) -> Result<Vec<ResolvedApiCall>, String> {
    let cs = match architecture {
        Architecture::X86 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .detail(true)
            .build(),
        Architecture::X86_64 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .detail(true)
            .build(),
    }
    .map_err(|error| format!("Failed to initialize Capstone: {error}"))?;

    let mut resolved = Vec::new();

    for instruction in instructions {
        if instruction.mnemonic != "call" {
            continue;
        }

        let decoded = cs
            .disasm_count(&instruction.bytes, instruction.address, 1)
            .map_err(|error| format!("Failed to decode instruction: {error}"))?;

        let Some(decoded_instruction) = decoded.iter().next() else {
            continue;
        };

        let detail = cs
            .insn_detail(decoded_instruction)
            .map_err(|error| format!("Failed to retrieve instruction detail: {error}"))?;

        let arch_detail = detail.arch_detail();

        let Some(x86_detail) = arch_detail.x86() else {
            continue;
        };

        let mut operands = x86_detail.operands();

        let Some(operand) = operands.next() else {
            continue;
        };

        let X86OperandType::Mem(memory) = &operand.op_type else {
            continue;
        };

        let base = cs.reg_name(memory.base());
        let index = cs.reg_name(memory.index());

        let target_address = match architecture {
            Architecture::X86_64
                if base.as_deref() == Some("rip") && is_invalid_register(index.as_deref()) =>
            {
                let next_instruction = instruction
                    .address
                    .checked_add(instruction.size as u64)
                    .ok_or_else(|| "Instruction address overflow".to_string())?;

                next_instruction
                    .checked_add_signed(memory.disp())
                    .ok_or_else(|| "RIP-relative address overflow".to_string())?
            }

            Architecture::X86
                if is_invalid_register(base.as_deref())
                    && is_invalid_register(index.as_deref()) =>
            {
                u32::try_from(memory.disp())
                    .map(u64::from)
                    .map_err(|_| "Invalid x86 absolute memory address".to_string())?
            }

            _ => continue,
        };

        let Some(import) = imports.iter().find(|import| {
            image_base
                .checked_add(import.iat_rva)
                .is_some_and(|iat_address| iat_address == target_address)
        }) else {
            continue;
        };

        resolved.push(ResolvedApiCall {
            instruction_address: instruction.address,
            instruction: format!("{} {}", instruction.mnemonic, instruction.operands),
            target_address,
            dll: import.dll.clone(),
            function: import.name.clone(),
            ordinal: import.ordinal,
        });
    }

    Ok(resolved)
}

fn is_invalid_register(register: Option<&str>) -> bool {
    matches!(register, None | Some("invalid"))
}

/// Resolves direct calls targeting executable sections of the PE image.
pub fn resolve_internal_calls(
    instructions: &[Instruction],
    sections: &[ExecutableSection],
    architecture: Architecture,
    image_base: u64,
) -> Result<Vec<ResolvedInternalCall>, String> {
    let cs = match architecture {
        Architecture::X86 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .detail(true)
            .build(),
        Architecture::X86_64 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .detail(true)
            .build(),
    }
    .map_err(|error| format!("Failed to initialize Capstone: {error}"))?;

    let mut resolved = Vec::new();

    for instruction in instructions {
        if instruction.mnemonic != "call" {
            continue;
        }

        let decoded = cs
            .disasm_count(&instruction.bytes, instruction.address, 1)
            .map_err(|error| format!("Failed to decode instruction: {error}"))?;

        let Some(decoded_instruction) = decoded.iter().next() else {
            continue;
        };

        let detail = cs
            .insn_detail(decoded_instruction)
            .map_err(|error| format!("Failed to retrieve instruction detail: {error}"))?;

        let arch_detail = detail.arch_detail();

        let Some(x86_detail) = arch_detail.x86() else {
            continue;
        };

        let mut operands = x86_detail.operands();

        let Some(operand) = operands.next() else {
            continue;
        };

        let X86OperandType::Imm(immediate) = &operand.op_type else {
            continue;
        };

        let Ok(target_address) = u64::try_from(*immediate) else {
            continue;
        };

        let target_rva = match target_address.checked_sub(image_base) {
            Some(rva) => rva,
            None => continue,
        };

        let Some(section) = sections.iter().find(|section| {
            let Some(section_start) = image_base.checked_add(section.virtual_address) else {
                return false;
            };

            let Some(section_end) = section_start.checked_add(section.virtual_size) else {
                return false;
            };

            target_address >= section_start && target_address < section_end
        }) else {
            continue;
        };

        resolved.push(ResolvedInternalCall {
            instruction_address: instruction.address,
            instruction: format!("{} {}", instruction.mnemonic, instruction.operands),
            target_address,
            target_rva,
            section: section.name.clone(),
        });
    }

    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disassembler::pe_reader::{disassemble_pe_executable_with_base, read_pe_executable};
    #[test]
    fn resolves_x64_rip_relative_iat_call() {
        let image_base = 0x140000000;
        let iat_rva = 0x2000;

        let instruction = Instruction {
            address: 0x140001000,
            size: 6,
            bytes: vec![0xFF, 0x15, 0xFA, 0x0F, 0x00, 0x00],
            mnemonic: "call".to_string(),
            operands: "qword ptr [rip + 0xffa]".to_string(),
        };

        let import = ImportedFunction {
            dll: "KERNEL32.dll".to_string(),
            name: Some("CreateFileW".to_string()),
            ordinal: None,
            iat_rva,
        };

        let results =
            resolve_api_calls(&[instruction], &[import], Architecture::X86_64, image_base)
                .expect("x64 API resolution should succeed");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].target_address, 0x140002000);
        assert_eq!(results[0].dll, "KERNEL32.dll");
        assert_eq!(results[0].function.as_deref(), Some("CreateFileW"));
    }

    #[test]
    fn resolves_x86_absolute_iat_call() {
        let image_base = 0x400000;
        let iat_rva = 0x2000;

        let instruction = Instruction {
            address: 0x401000,
            size: 6,
            bytes: vec![0xFF, 0x15, 0x00, 0x20, 0x40, 0x00],
            mnemonic: "call".to_string(),
            operands: "dword ptr [0x402000]".to_string(),
        };

        let import = ImportedFunction {
            dll: "USER32.dll".to_string(),
            name: Some("MessageBoxW".to_string()),
            ordinal: None,
            iat_rva,
        };

        let results = resolve_api_calls(&[instruction], &[import], Architecture::X86, image_base)
            .expect("x86 API resolution should succeed");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].target_address, 0x402000);
        assert_eq!(results[0].function.as_deref(), Some("MessageBoxW"));
    }

    #[test]
    fn resolves_ordinal_based_api_call() {
        let image_base = 0x140000000;
        let iat_rva = 0x2000;

        let instruction = Instruction {
            address: 0x140001000,
            size: 6,
            bytes: vec![0xFF, 0x15, 0xFA, 0x0F, 0x00, 0x00],
            mnemonic: "call".to_string(),
            operands: "qword ptr [rip + 0xffa]".to_string(),
        };

        let import = ImportedFunction {
            dll: "KERNEL32.dll".to_string(),
            name: None,
            ordinal: Some(123),
            iat_rva,
        };

        let results =
            resolve_api_calls(&[instruction], &[import], Architecture::X86_64, image_base)
                .expect("Ordinal API resolution should succeed");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].dll, "KERNEL32.dll");
        assert_eq!(results[0].function, None);
        assert_eq!(results[0].ordinal, Some(123));
        assert_eq!(results[0].target_address, 0x140002000);
    }

    #[test]
    fn ignores_unmatched_iat_target() {
        let instruction = Instruction {
            address: 0x140001000,
            size: 6,
            bytes: vec![0xFF, 0x15, 0xFA, 0x0F, 0x00, 0x00],
            mnemonic: "call".to_string(),
            operands: "qword ptr [rip + 0xffa]".to_string(),
        };

        let import = ImportedFunction {
            dll: "KERNEL32.dll".to_string(),
            name: Some("CreateFileW".to_string()),
            ordinal: None,
            iat_rva: 0x3000,
        };

        let results =
            resolve_api_calls(&[instruction], &[import], Architecture::X86_64, 0x140000000)
                .expect("API resolution should succeed");

        assert!(results.is_empty());
    }
    #[test]
    fn resolves_api_calls_from_real_pe_executable() {
        let path = std::env::current_exe().expect("test executable path should be available");

        let executable = read_pe_executable(&path).expect("test executable should parse as PE");

        assert!(
            !executable.imports.is_empty(),
            "test executable should contain PE imports"
        );

        let instructions = disassemble_pe_executable_with_base(&path, None)
            .expect("test executable should disassemble");

        assert!(
            !instructions.is_empty(),
            "test executable should contain disassembled instructions"
        );

        let resolved = resolve_api_calls(
            &instructions,
            &executable.imports,
            executable.architecture,
            executable.image_base,
        )
        .expect("API resolution should succeed");

        assert!(
            !resolved.is_empty(),
            "test executable should contain resolvable API calls"
        );

        for call in &resolved {
            assert!(
                executable.imports.iter().any(|import| {
                    executable
                        .image_base
                        .checked_add(import.iat_rva)
                        .is_some_and(|address| address == call.target_address)
                        && import.dll == call.dll
                        && import.name == call.function
                        && import.ordinal == call.ordinal
                }),
                "resolved API call must match an imported function"
            );
        }
    }

    #[test]
    fn resolves_direct_call_to_executable_section() {
        let image_base = 0x00007FF621E00000;

        let instruction = Instruction {
            address: 0x00007FF621EE1150,
            size: 5,
            bytes: vec![0xE8, 0x4B, 0xB1, 0x0E, 0x00],
            mnemonic: "call".to_string(),
            operands: "0x7ff621fcc2a0".to_string(),
        };

        let sections = vec![ExecutableSection {
            name: ".text".to_string(),
            virtual_address: 0x001CC000,
            virtual_size: 0x1000,
            bytes: Vec::new(),
        }];

        let results =
            resolve_internal_calls(&[instruction], &sections, Architecture::X86_64, image_base)
                .expect("Internal call resolution should succeed");

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].target_address, 0x00007FF621FCC2A0);
        assert_eq!(results[0].target_rva, 0x001CC2A0);
        assert_eq!(results[0].section, ".text");
    }
}
