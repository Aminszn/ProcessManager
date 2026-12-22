use std::fs;
use std::path::Path;

use serde::Serialize;

use super::engine::disassemble;
use super::instruction::Instruction;

use goblin::Object;

use super::architecture::Architecture;

#[derive(Debug, Clone)]
pub struct ExecutableSection {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PeExecutable {
    pub imports: Vec<ImportedFunction>,
    pub exports: Vec<ExportedFunction>,
    pub architecture: Architecture,
    pub image_base: u64,
    pub sections: Vec<ExecutableSection>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportedFunction {
    pub dll: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    pub iat_rva: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportedFunction {
    pub name: Option<String>,
    pub ordinal: u32,
    pub rva: u64,
}
/// Reads a PE executable, detects its architecture,
/// and extracts its executable sections.
pub fn read_pe_executable(path: &Path) -> Result<PeExecutable, String> {
    let data = fs::read(path).map_err(|error| format!("Failed to read PE executable: {error}"))?;

    let object =
        Object::parse(&data).map_err(|error| format!("Failed to parse executable: {error}"))?;

    let pe = match object {
        Object::PE(pe) => pe,
        _ => return Err("File is not a PE executable".to_string()),
    };

    let architecture = match pe.header.coff_header.machine {
        0x014C => Architecture::X86,
        0x8664 => Architecture::X86_64,
        machine => {
            return Err(format!(
                "Unsupported PE machine architecture: 0x{machine:04X}"
            ));
        }
    };

    let image_base = pe.image_base;

    let imports = pe
        .imports
        .iter()
        .map(|import| {
            let is_ordinal_import = import.name.is_empty();

            ImportedFunction {
                dll: import.dll.to_string(),
                name: (!is_ordinal_import).then(|| import.name.to_string()),
                ordinal: is_ordinal_import.then_some(import.ordinal),
                iat_rva: import.offset as u64,
            }
        })
        .collect();

    let exports = pe
        .exports
        .iter()
        .enumerate()
        .map(|(index, export)| {
            let export_data = pe
                .export_data
                .as_ref()
                .ok_or_else(|| "Export metadata is missing".to_string())?;

            let ordinal_index = export_data
                .export_ordinal_table
                .get(index)
                .ok_or_else(|| format!("Missing ordinal for export index {index}"))?;

            let ordinal = export_data
                .export_directory_table
                .ordinal_base
                .checked_add(*ordinal_index as u32)
                .ok_or_else(|| "Export ordinal overflow".to_string())?;

            Ok(ExportedFunction {
                name: export.name.map(str::to_string),
                ordinal,
                rva: export.rva as u64,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    let mut sections = Vec::new();

    for section in &pe.sections {
        // IMAGE_SCN_MEM_EXECUTE
        if section.characteristics & 0x2000_0000 == 0 {
            continue;
        }

        let start = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;
        let virtual_size = section.virtual_size as usize;
        let size = raw_size.min(virtual_size);

        if size == 0 {
            continue;
        }

        let end = start
            .checked_add(size)
            .ok_or_else(|| "PE section range overflow".to_string())?;

        let bytes = data
            .get(start..end)
            .ok_or_else(|| "PE section extends beyond file boundaries".to_string())?
            .to_vec();

        let name = section
            .name()
            .map_err(|error| format!("Invalid PE section name: {error}"))?
            .to_string();

        sections.push(ExecutableSection {
            name,
            virtual_address: section.virtual_address as u64,
            virtual_size: section.virtual_size as u64,
            bytes,
        });
    }

    Ok(PeExecutable {
        imports,
        exports,
        architecture,
        image_base,
        sections,
    })
}

/// Disassembles all executable sections in a PE file
/// using the executable's preferred image base.
pub fn disassemble_pe_executable(path: &Path) -> Result<Vec<Instruction>, String> {
    disassemble_pe_executable_with_base(path, None)
}

/// Disassembles all executable sections in a PE file,
/// optionally using the module's actual loaded base address.
pub fn disassemble_pe_executable_with_base(
    path: &Path,
    loaded_base: Option<u64>,
) -> Result<Vec<Instruction>, String> {
    let executable = read_pe_executable(path)?;

    let image_base = loaded_base.unwrap_or(executable.image_base);

    let mut instructions = Vec::new();

    for section in &executable.sections {
        let address = image_base
            .checked_add(section.virtual_address)
            .ok_or_else(|| format!("Virtual address overflow in section: {}", section.name))?;

        let section_instructions = disassemble(&section.bytes, address, executable.architecture)
            .map_err(|error| format!("Failed to disassemble section {}: {error}", section.name))?;

        instructions.extend(section_instructions);
    }

    Ok(instructions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_pe_executable_sections() {
        let path = std::env::current_exe().expect("test executable path should be available");

        let executable = read_pe_executable(&path).expect("test executable should parse as PE");

        assert_eq!(executable.architecture, Architecture::X86_64);
        assert!(executable.image_base > 0);
        assert!(!executable.sections.is_empty());

        for section in &executable.sections {
            assert!(!section.name.is_empty());
            assert!(!section.bytes.is_empty());
            assert!(section.bytes.len() as u64 <= section.virtual_size);
        }
    }

    #[test]
    fn disassembles_pe_executable_sections() {
        let path = std::env::current_exe().expect("test executable path should be available");

        let instructions =
            disassemble_pe_executable(&path).expect("test executable sections should disassemble");

        assert!(!instructions.is_empty());

        for instruction in &instructions {
            assert!(instruction.size > 0);
            assert!(!instruction.mnemonic.is_empty());
        }
    }

    #[test]
    fn disassembles_pe_using_loaded_module_base() {
        let path = std::env::current_exe().expect("test executable path should be available");

        let executable = read_pe_executable(&path).expect("test executable should parse as PE");

        let loaded_base = 0x0000_0001_4000_0000_u64;

        let instructions = disassemble_pe_executable_with_base(&path, Some(loaded_base))
            .expect("executable should disassemble using loaded base");

        assert!(!instructions.is_empty());

        let first_section = executable
            .sections
            .first()
            .expect("executable should contain an executable section");

        let expected_address = loaded_base + first_section.virtual_address;

        assert_eq!(instructions[0].address, expected_address);
    }
}
