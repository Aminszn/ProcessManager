use capstone::prelude::*;

use super::architecture::Architecture;
use super::instruction::Instruction;

/// Disassembles machine-code bytes using Capstone.
pub fn disassemble(
    code: &[u8],
    address: u64,
    architecture: Architecture,
) -> Result<Vec<Instruction>, String> {
    let cs = match architecture {
        Architecture::X86 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode32)
            .build(),
        Architecture::X86_64 => Capstone::new()
            .x86()
            .mode(arch::x86::ArchMode::Mode64)
            .build(),
    }
    .map_err(|error| format!("Failed to initialize Capstone: {error}"))?;

    let decoded = cs
        .disasm_all(code, address)
        .map_err(|error| format!("Disassembly failed: {error}"))?;

    let instructions = decoded
        .iter()
        .map(|instruction| Instruction {
            address: instruction.address(),
            size: instruction.bytes().len() as u16,
            bytes: instruction.bytes().to_vec(),
            mnemonic: instruction.mnemonic().unwrap_or("").to_string(),
            operands: instruction.op_str().unwrap_or("").to_string(),
        })
        .collect();

    Ok(instructions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disassembles_x86_instruction() {
        let code = [0xB8, 0x01, 0x00, 0x00, 0x00];

        let instructions = disassemble(&code, 0x401000, Architecture::X86)
            .expect("x86 disassembly should succeed");

        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0].address, 0x401000);
        assert_eq!(instructions[0].size, 5);
        assert_eq!(instructions[0].bytes, code);
        assert_eq!(instructions[0].mnemonic, "mov");
        assert_eq!(instructions[0].operands, "eax, 1");
    }

    #[test]
    fn disassembles_x86_64_instruction() {
        let code = [0x48, 0x89, 0xD8];

        let instructions = disassemble(&code, 0x140001000, Architecture::X86_64)
            .expect("x86-64 disassembly should succeed");

        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0].address, 0x140001000);
        assert_eq!(instructions[0].size, 3);
        assert_eq!(instructions[0].bytes, code);
        assert_eq!(instructions[0].mnemonic, "mov");
        assert_eq!(instructions[0].operands, "rax, rbx");
    }
}
