#include "disasm/disassembler.h"

#include <Zydis/Zydis.h>
#include <fmt/format.h>

namespace x64dbgr {

namespace {

ZydisDecoder& decoder() {
    static ZydisDecoder dec = [] {
        ZydisDecoder d;
        ZydisDecoderInit(&d, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        return d;
    }();
    return dec;
}

ZydisFormatter& formatter() {
    static ZydisFormatter inst = [] {
        ZydisFormatter f;
        ZydisFormatterInit(&f, ZYDIS_FORMATTER_STYLE_INTEL);
        return f;
    }();
    return inst;
}

std::string toHexBytes(const uint8_t* code, size_t len) {
    std::string out;
    for (size_t i = 0; i < len; ++i) {
        if (i) {
            out.push_back(' ');
        }
        out += fmt::format("{:02x}", code[i]);
    }
    return out;
}

} // namespace

Disassembler::Disassembler() {
    // Force lazy init of the static decoder/formatter on construction.
    (void) decoder();
    (void) formatter();
}

Instruction Disassembler::decodeOne(const uint8_t* code, size_t len,
                                    uint64_t runtimeAddress) const {
    Instruction out;
    out.address = runtimeAddress;

    ZydisDecodedInstruction insn;
    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus status =
        ZydisDecoderDecodeFull(&decoder(), code, len, &insn, operands);
    if (!ZYAN_SUCCESS(status)) {
        return out;
    }

    out.length = insn.length;
    out.bytes = toHexBytes(code, insn.length);
    out.mnemonic = ZydisMnemonicGetString(insn.mnemonic);
    out.isCall = insn.meta.category == ZYDIS_CATEGORY_CALL;
    out.isRet = insn.meta.category == ZYDIS_CATEGORY_RET;
    out.isJmp = insn.mnemonic == ZYDIS_MNEMONIC_JMP;

    if ((out.isCall || out.isJmp) && insn.operand_count_visible > 0) {
        ZyanU64 target = 0;
        if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&insn, &operands[0],
                                                   runtimeAddress, &target))) {
            out.callTarget = target;
        }
    }

    char text[256];
    if (ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&formatter(), &insn, operands,
                                                      insn.operand_count_visible, text,
                                                      sizeof(text), runtimeAddress, ZYAN_NULL))) {
        out.text = text;
        // Split mnemonic and operands for column display.
        auto space = out.text.find(' ');
        if (space != std::string::npos) {
            out.operands = out.text.substr(space + 1);
        }
    } else {
        out.text = out.mnemonic;
    }

    out.isValid = true;
    return out;
}

std::vector<Instruction> Disassembler::decode(const uint8_t* code, size_t len,
                                              uint64_t runtimeAddress,
                                              size_t maxInstructions) const {
    std::vector<Instruction> result;
    size_t offset = 0;
    for (size_t i = 0; i < maxInstructions && offset < len; ++i) {
        Instruction insn = decodeOne(code + offset, len - offset, runtimeAddress + offset);
        if (!insn.isValid || insn.length == 0) {
            break;
        }
        offset += insn.length;
        result.push_back(std::move(insn));
    }
    return result;
}

} // namespace x64dbgr
