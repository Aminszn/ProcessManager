use serde::Serialize;

use super::api_resolver::ResolvedApiCall;

/// Represents a single disassembled machine instruction.
#[derive(Debug, Clone, Serialize)]
pub struct Instruction {
    pub address: u64,
    pub size: u16,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
}

/// Represents an instruction enriched with resolved API metadata.
#[derive(Debug, Clone, Serialize)]
pub struct AnalyzedInstruction {
    pub address: u64,
    pub size: u16,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub operands: String,
    pub api_call: Option<ResolvedApiCall>,
}
