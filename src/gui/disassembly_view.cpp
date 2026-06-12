#include "gui/app.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

#include <fmt/format.h>

#include "disasm/disassembler.h"
#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
const ImVec4 kColAddrRip = ImVec4(0.55f, 1.00f, 0.55f, 1.0f);
const ImVec4 kColBytes = ImVec4(0.55f, 0.55f, 0.57f, 1.0f);
const ImVec4 kColMnemonic = ImVec4(0.85f, 0.85f, 0.88f, 1.0f);
const ImVec4 kColBranch = ImVec4(0.95f, 0.80f, 0.40f, 1.0f);
const ImVec4 kColRet = ImVec4(0.95f, 0.55f, 0.85f, 1.0f);
const ImVec4 kColReg = ImVec4(0.55f, 0.78f, 1.00f, 1.0f);
const ImVec4 kColImm = ImVec4(0.80f, 0.68f, 0.45f, 1.0f);
const ImVec4 kColPunct = ImVec4(0.70f, 0.70f, 0.72f, 1.0f);
const ImVec4 kColComment = ImVec4(0.45f, 0.72f, 0.50f, 1.0f);
const ImVec4 kColSelect = ImVec4(0.20f, 0.30f, 0.50f, 0.85f);

const std::unordered_set<std::string>& registerNames() {
    static const std::unordered_set<std::string> regs = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
        "ax",  "bx",  "cx",  "dx",  "si",  "di",  "bp",  "sp",
        "al",  "bl",  "cl",  "dl",  "ah",  "bh",  "ch",  "dh",
        "sil", "dil", "bpl", "spl", "cs",  "ds",  "es",  "fs", "gs", "ss",
        "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7"};
    return regs;
}

void sameLineTight() {
    ImGui::SameLine(0.0f, 0.0f);
}

void drawOperands(const std::string& ops) {
    std::string token;
    bool first = true;
    auto flush = [&]() {
        if (token.empty()) {
            return;
        }
        std::string lower = token;
        for (char& ch : lower) {
            ch = (char) std::tolower((unsigned char) ch);
        }
        ImVec4 color = kColMnemonic;
        if (registerNames().count(lower)) {
            color = kColReg;
        } else if (token.size() > 1 && token[0] == '0' && (token[1] == 'x' || token[1] == 'X')) {
            color = kColImm;
        } else if (std::isdigit((unsigned char) token[0])) {
            color = kColImm;
        }
        if (!first) {
            sameLineTight();
        }
        ImGui::TextColored(color, "%s", token.c_str());
        first = false;
        token.clear();
    };

    for (char ch : ops) {
        if (std::isalnum((unsigned char) ch) || ch == '_') {
            token += ch;
        } else {
            flush();
            if (!first) {
                sameLineTight();
            }
            char punct[2] = {ch, '\0'};
            ImGui::TextColored(kColPunct, "%s", punct);
            first = false;
        }
    }
    flush();
}

std::string commentFor(const GuiContext& ctx, const Instruction& insn) {
    if (!ctx.state.symbols) {
        return {};
    }
    if (insn.isCall || (!insn.mnemonic.empty() && insn.mnemonic[0] == 'j')) {
        size_t pos = insn.operands.find("0x");
        if (pos != std::string::npos) {
            uint64_t target = std::strtoull(insn.operands.c_str() + pos, nullptr, 16);
            auto hit = ctx.state.symbols->resolve(target);
            if (hit.found) {
                return hit.display();
            }
        }
    }
    auto self = ctx.state.symbols->resolve(insn.address);
    if (self.found && self.offset == 0) {
        return self.name;
    }
    return {};
}

} // namespace

void drawDisassemblyView(GuiContext& ctx) {
    ImGui::Begin("Disassembly");

    // Navigation bar: follow toggle + goto address.
    bool followChanged = ImGui::Checkbox("Follow RIP", &ctx.disasmFollow);
    ImGui::SameLine(0.0f, 16.0f);
    ImGui::TextDisabled("Goto:");
    ImGui::SameLine();
    ImGui::PushItemWidth(160.0f);
    bool gotoSubmit = ImGui::InputTextWithHint("##goto", "0x... or symbol", ctx.gotoBuf,
                                               sizeof(ctx.gotoBuf),
                                               ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::PopItemWidth();
    ImGui::SameLine();
    if (ImGui::Button("Go") || gotoSubmit) {
        uint64_t addr = 0;
        std::string g = ctx.gotoBuf;
        if (g.rfind("0x", 0) == 0 || g.rfind("0X", 0) == 0) {
            addr = std::strtoull(g.c_str(), nullptr, 16);
        } else if (!g.empty() && std::isxdigit((unsigned char) g[0]) &&
                   g.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos) {
            addr = std::strtoull(g.c_str(), nullptr, 16);
        } else if (ctx.state.symbols && !g.empty()) {
            ctx.state.symbols->lookup(g, addr);
        }
        if (addr != 0) {
            ctx.disasmFollow = false;
            ctx.disasmGotoAddr = addr;
        }
    }
    if (followChanged && ctx.disasmFollow) {
        ctx.disasmGotoAddr = 0;
    }

    // Selection info strip.
    if (!ctx.disasmSelection.empty()) {
        ImGui::SameLine(0.0f, 16.0f);
        ImGui::TextDisabled("[%zu selected]", ctx.disasmSelection.size());
    }

    // Request the right window from the engine when the desired view changes.
    uint64_t wantBase = ctx.disasmFollow ? 0 : ctx.disasmGotoAddr;
    uint64_t wantLen = ctx.disasmFollow ? 0 : 2048;
    if (wantBase != ctx.sentDisasmBase || wantLen != ctx.sentDisasmLen) {
        Command cmd;
        cmd.type = CommandType::SetDisasmView;
        cmd.address = wantBase;
        cmd.length = wantLen;
        ctx.commands.push(cmd);
        ctx.sentDisasmBase = wantBase;
        ctx.sentDisasmLen = wantLen;
    }

    ImGui::Separator();

    if (!ctx.state.launched || ctx.state.disasmWindow.empty()) {
        ImGui::TextDisabled(ctx.state.exited ? "Process exited." : "No target launched.");
        ImGui::End();
        return;
    }

    const uint64_t rip = ctx.state.registers.rip;
    bool ripMoved = rip != ctx.prevRip;
    if (ctx.disasmFollow && ripMoved) {
        ctx.scrollToRip = true;
        ctx.prevRip = rip;
    }

    std::vector<Instruction> insns = ctx.disasm.decode(ctx.state.disasmWindow.data(),
                                                       ctx.state.disasmWindow.size(),
                                                       ctx.state.disasmBase, 256);

    auto isBreakpoint = [&](uint64_t addr) {
        return std::binary_search(ctx.state.breakpoints.begin(), ctx.state.breakpoints.end(),
                                  addr);
    };
    auto isHwBreakpoint = [&](uint64_t addr) {
        return std::binary_search(ctx.state.hardwareBreakpoints.begin(),
                                  ctx.state.hardwareBreakpoints.end(), addr);
    };

    // Selection: handle clicks in the table area
    // We track selection by instruction index into the current `insns` vector.

    ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(6, 1));
    if (ImGui::BeginTable("disasm", 5,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg)) {
        ImGui::TableSetupColumn("##bp", ImGuiTableColumnFlags_WidthFixed, 26.0f);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 130.0f);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 170.0f);
        ImGui::TableSetupColumn("Disassembly", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Comment", ImGuiTableColumnFlags_WidthFixed, 200.0f);

        // Right-click context menu applies to the selection (or to the
        // right-clicked row if it isn't part of the current selection).
        int contextRow = -1;

        for (int idx = 0; idx < (int)insns.size(); ++idx) {
            const Instruction& insn = insns[idx];
            ImGui::TableNextRow();

            const bool atRip = insn.address == rip;
            const bool hasBp = isBreakpoint(insn.address);
            const bool hasHw = isHwBreakpoint(insn.address);
            const bool isSel = ctx.disasmSelection.count(idx) > 0;

            // Row background: selection > breakpoint > RIP > default.
            if (isSel) {
                ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0,
                                       ImGui::GetColorU32(kColSelect));
            } else if (hasBp || hasHw) {
                ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0,
                                       ImGui::GetColorU32(ImVec4(0.45f, 0.12f, 0.12f, 0.85f)));
            } else if (atRip) {
                ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0,
                                       ImGui::GetColorU32(ImVec4(0.16f, 0.34f, 0.18f, 0.90f)));
            }

            // Breakpoint toggle column (unchanged behaviour).
            ImGui::TableSetColumnIndex(0);
            ImGui::PushID(idx);
            const char* mark = hasHw ? "[H]" : hasBp ? "[*]" : "[ ]";
            ImVec4 mcol = (hasBp || hasHw) ? ImVec4(0.95f, 0.30f, 0.30f, 1.0f)
                                           : ImVec4(0.35f, 0.35f, 0.37f, 1.0f);
            ImGui::PushStyleColor(ImGuiCol_Text, mcol);
            if (ImGui::Selectable(mark, false)) {
                Command cmd;
                cmd.type = CommandType::ToggleBreakpoint;
                cmd.address = insn.address;
                ctx.commands.push(cmd);
            }
            ImGui::PopStyleColor();
            ImGui::PopID();

            // Address column — invisible selectable for row click + context menu.
            ImGui::TableSetColumnIndex(1);
            ImGui::PushID(idx + 0x10000);
            if (ImGui::Selectable("##sel", isSel,
                                  ImGuiSelectableFlags_SpanAllColumns |
                                      ImGuiSelectableFlags_AllowOverlap |
                                      ImGuiSelectableFlags_AllowDoubleClick)) {
                const bool shift = ImGui::GetIO().KeyShift;
                const bool ctrl = ImGui::GetIO().KeyCtrl;

                if (shift && ctx.disasmLastClicked >= 0) {
                    // Shift: select range from anchor to here.
                    int lo = std::min(ctx.disasmLastClicked, idx);
                    int hi = std::max(ctx.disasmLastClicked, idx);
                    if (!ctrl) ctx.disasmSelection.clear();
                    for (int j = lo; j <= hi; ++j)
                        ctx.disasmSelection.insert(j);
                } else if (ctrl) {
                    // Ctrl: toggle this row.
                    if (isSel)
                        ctx.disasmSelection.erase(idx);
                    else
                        ctx.disasmSelection.insert(idx);
                    ctx.disasmLastClicked = idx;
                } else {
                    // Plain click: select only this row.
                    ctx.disasmSelection.clear();
                    ctx.disasmSelection.insert(idx);
                    ctx.disasmLastClicked = idx;
                }
            }
            // Right-click: if row is not in selection, make it the sole selection.
            if (ImGui::IsItemClicked(ImGuiMouseButton_Right)) {
                if (!isSel) {
                    ctx.disasmSelection.clear();
                    ctx.disasmSelection.insert(idx);
                    ctx.disasmLastClicked = idx;
                }
                contextRow = idx;
            }
            ImGui::SameLine();
            ImGui::TextColored(atRip ? kColAddrRip : kColAddr, "%s%012llx", atRip ? "> " : "  ",
                               (unsigned long long) insn.address);
            ImGui::PopID();

            // Bytes.
            ImGui::TableSetColumnIndex(2);
            ImGui::TextColored(kColBytes, "%s", insn.bytes.c_str());

            // Disassembly.
            ImGui::TableSetColumnIndex(3);
            ImVec4 col = kColMnemonic;
            if (insn.isCall || (!insn.mnemonic.empty() && insn.mnemonic[0] == 'j')) {
                col = kColBranch;
            } else if (insn.mnemonic.rfind("ret", 0) == 0) {
                col = kColRet;
            }
            ImGui::TextColored(col, "%-7s", insn.mnemonic.c_str());
            if (!insn.operands.empty()) {
                ImGui::SameLine(0.0f, 6.0f);
                drawOperands(insn.operands);
            }

            // Comment.
            ImGui::TableSetColumnIndex(4);
            std::string comment = commentFor(ctx, insn);
            if (!comment.empty()) {
                ImGui::TextColored(kColComment, "%s", comment.c_str());
            }

            if (atRip && ctx.scrollToRip) {
                ImGui::SetScrollHereY(0.35f);
            }
        }

        // Context menu (applies to the whole selection)
        if (contextRow >= 0) {
            ImGui::OpenPopup("disasm_ctx");
        }
        if (ImGui::BeginPopup("disasm_ctx")) {
            const auto& sel = ctx.disasmSelection;
            int selCount = (int)sel.size();
            bool single = selCount == 1;
            int firstIdx = sel.empty() ? -1 : *sel.begin();
            const Instruction* firstInsn = (firstIdx >= 0 && firstIdx < (int)insns.size())
                                               ? &insns[firstIdx]
                                               : nullptr;

            // Execution control (single-row only)
            if (firstInsn && single) {
                if (ImGui::MenuItem("Set RIP here")) {
                    Command c;
                    c.type = CommandType::SetRegister;
                    c.text = "rip";
                    c.value = firstInsn->address;
                    ctx.commands.push(c);
                }
            }
            if (single && firstInsn && firstInsn->address == rip) {
                if (ImGui::MenuItem("Skip this instruction")) {
                    Command c;
                    c.type = CommandType::SetRegister;
                    c.text = "rip";
                    c.value = firstInsn->address + firstInsn->length;
                    ctx.commands.push(c);
                }
            }
            if (single) {
                if (ImGui::MenuItem("Force RET (pop stack -> RIP)")) {
                    // Read [RSP] -> new RIP, RSP += 8.
                    uint64_t rsp = ctx.state.registers.rsp;
                    Memory mem(ctx.state.pid);
                    uint64_t retAddr = 0;
                    if (mem.read(rsp, &retAddr, 8) == 8 && retAddr != 0) {
                        Command c1;
                        c1.type = CommandType::SetRegister;
                        c1.text = "rip";
                        c1.value = retAddr;
                        ctx.commands.push(c1);
                        Command c2;
                        c2.type = CommandType::SetRegister;
                        c2.text = "rsp";
                        c2.value = rsp + 8;
                        ctx.commands.push(c2);
                    }
                }
            }
            if (firstInsn && single && firstInsn->isCall && firstInsn->callTarget != 0) {
                std::string label = fmt::format("Follow call -> 0x{:x}", firstInsn->callTarget);
                if (ctx.state.symbols) {
                    auto hit = ctx.state.symbols->resolve(firstInsn->callTarget);
                    if (hit.found)
                        label = fmt::format("Follow call -> {}", hit.display());
                }
                if (ImGui::MenuItem(label.c_str())) {
                    ctx.disasmFollow = false;
                    ctx.disasmGotoAddr = firstInsn->callTarget;
                }
            }

            ImGui::Separator();

            // Stack / return spoofing
            if (single) {
                if (ImGui::MenuItem("Spoof return address...")) {
                    ctx.stackWriteOffset = 0;
                    std::snprintf(ctx.stackWriteLabel, sizeof(ctx.stackWriteLabel),
                                  "Spoof Return [RSP]");
                    ctx.stackWriteBuf[0] = '\0';
                    if (firstInsn) {
                        std::snprintf(ctx.stackWriteBuf, sizeof(ctx.stackWriteBuf),
                                      "%llx", (unsigned long long)firstInsn->address);
                    }
                    ctx.stackWriteFocus = true;
                    ctx.stackWriteOpen = true;
                }
                if (ImGui::BeginMenu("Write to stack...")) {
                    static const uint64_t offsets[] = {0, 8, 16, 24, 32, 40, 48, 56};
                    for (uint64_t off : offsets) {
                        std::string lbl = fmt::format("[RSP+0x{:x}]", off);
                        // Show current value at that offset.
                        uint64_t cur = 0;
                        Memory mem(ctx.state.pid);
                        if (ctx.state.pid > 0)
                            mem.read(ctx.state.registers.rsp + off, &cur, 8);
                        std::string full = fmt::format("{} = 0x{:x}", lbl, cur);
                        if (ImGui::MenuItem(full.c_str())) {
                            ctx.stackWriteOffset = off;
                            std::snprintf(ctx.stackWriteLabel, sizeof(ctx.stackWriteLabel),
                                          "Write to [RSP+0x%llx]", (unsigned long long)off);
                            std::snprintf(ctx.stackWriteBuf, sizeof(ctx.stackWriteBuf),
                                          "%llx", (unsigned long long)cur);
                            ctx.stackWriteFocus = true;
                            ctx.stackWriteOpen = true;
                        }
                    }
                    ImGui::EndMenu();
                }
                if (firstInsn && ImGui::MenuItem("Push address onto stack")) {
                    // Decrement RSP by 8, write this address there.
                    uint64_t newRsp = ctx.state.registers.rsp - 8;
                    Command c1;
                    c1.type = CommandType::SetRegister;
                    c1.text = "rsp";
                    c1.value = newRsp;
                    ctx.commands.push(c1);
                    Command c2;
                    c2.type = CommandType::WriteMemory;
                    c2.address = newRsp;
                    c2.bytes.resize(8);
                    uint64_t val = firstInsn->address;
                    std::memcpy(c2.bytes.data(), &val, 8);
                    ctx.commands.push(c2);
                }
            }

            ImGui::Separator();

            // Breakpoints (works on selection)
            {
                std::string bpLabel = selCount > 1
                    ? fmt::format("Set breakpoint on all ({} insns)", selCount)
                    : "Toggle breakpoint";
                if (ImGui::MenuItem(bpLabel.c_str())) {
                    for (int i : sel) {
                        if (i < 0 || i >= (int)insns.size()) continue;
                        Command c;
                        c.type = selCount > 1 ? CommandType::AddBreakpoint
                                              : CommandType::ToggleBreakpoint;
                        c.address = insns[i].address;
                        ctx.commands.push(c);
                    }
                }
            }
            if (firstInsn && single) {
                if (ImGui::MenuItem("Toggle hardware breakpoint")) {
                    Command c;
                    c.type = CommandType::ToggleHardwareBreakpoint;
                    c.address = firstInsn->address;
                    ctx.commands.push(c);
                }
            }
            {
                std::string rmLabel = selCount > 1
                    ? fmt::format("Remove breakpoints ({} insns)", selCount)
                    : "Remove breakpoint";
                if (ImGui::MenuItem(rmLabel.c_str())) {
                    for (int i : sel) {
                        if (i < 0 || i >= (int)insns.size()) continue;
                        Command c;
                        c.type = CommandType::RemoveBreakpoint;
                        c.address = insns[i].address;
                        ctx.commands.push(c);
                    }
                }
            }
            if (firstInsn && single) {
                if (ImGui::MenuItem("Set hook...")) {
                    std::string label;
                    if (ctx.state.symbols) {
                        auto hit = ctx.state.symbols->resolve(firstInsn->address);
                        if (hit.found) label = hit.display();
                    }
                    ctx.openHookEditor(firstInsn->address, label, std::string{});
                }
            }

            ImGui::Separator();

            // Patching (works on selection)
            {
                // Compute total bytes in selection.
                size_t totalBytes = 0;
                for (int i : sel) {
                    if (i >= 0 && i < (int)insns.size())
                        totalBytes += insns[i].length;
                }
                std::string nopLabel = fmt::format("NOP out ({} bytes)", totalBytes);
                if (ImGui::MenuItem(nopLabel.c_str())) {
                    for (int i : sel) {
                        if (i < 0 || i >= (int)insns.size()) continue;
                        Command c;
                        c.type = CommandType::WriteMemory;
                        c.address = insns[i].address;
                        c.bytes.assign(insns[i].length, 0x90);
                        ctx.commands.push(c);
                    }
                }
                std::string int3Label = fmt::format("Fill INT3 ({} bytes)", totalBytes);
                if (ImGui::MenuItem(int3Label.c_str())) {
                    for (int i : sel) {
                        if (i < 0 || i >= (int)insns.size()) continue;
                        Command c;
                        c.type = CommandType::WriteMemory;
                        c.address = insns[i].address;
                        c.bytes.assign(insns[i].length, 0xCC);
                        ctx.commands.push(c);
                    }
                }
            }

            ImGui::Separator();

            // Conditional breakpoint (single)
            if (firstInsn && single) {
                ImGui::TextDisabled("Conditional (e.g. rax==0x5):");
                if (ImGui::InputText("##cond", ctx.editBuf, sizeof(ctx.editBuf),
                                     ImGuiInputTextFlags_EnterReturnsTrue)) {
                    Command c;
                    c.type = CommandType::SetConditionalBreakpoint;
                    c.address = firstInsn->address;
                    c.text = ctx.editBuf;
                    ctx.commands.push(c);
                    ctx.editBuf[0] = '\0';
                    ImGui::CloseCurrentPopup();
                }
            }

            ImGui::Separator();

            // Copy
            if (ImGui::BeginMenu("Copy")) {
                if (ImGui::MenuItem("Addresses")) {
                    std::string text;
                    for (int i : sel) {
                        if (i < 0 || i >= (int)insns.size()) continue;
                        if (!text.empty()) text += '\n';
                        text += fmt::format("0x{:x}", insns[i].address);
                    }
                    ImGui::SetClipboardText(text.c_str());
                }
                if (ImGui::MenuItem("Disassembly")) {
                    std::string text;
                    for (int i : sel) {
                        if (i < 0 || i >= (int)insns.size()) continue;
                        if (!text.empty()) text += '\n';
                        text += fmt::format("0x{:x}  {}", insns[i].address, insns[i].text);
                    }
                    ImGui::SetClipboardText(text.c_str());
                }
                if (ImGui::MenuItem("Bytes (hex)")) {
                    std::string text;
                    for (int i : sel) {
                        if (i < 0 || i >= (int)insns.size()) continue;
                        if (!text.empty()) text += ' ';
                        text += insns[i].bytes;
                    }
                    ImGui::SetClipboardText(text.c_str());
                }
                ImGui::EndMenu();
            }

            ImGui::EndPopup();
        }

        ImGui::EndTable();
    }
    ImGui::PopStyleVar();

    // Clear selection when view window changes (navigation invalidates indices).
    static uint64_t lastBase = 0;
    if (ctx.state.disasmBase != lastBase) {
        ctx.disasmSelection.clear();
        ctx.disasmLastClicked = -1;
        lastBase = ctx.state.disasmBase;
    }

    ctx.scrollToRip = false;

    // Stack write popup
    if (ctx.stackWriteFocus) {
        ImGui::OpenPopup("Stack Write");
        ctx.stackWriteFocus = false;
    }
    ImGui::SetNextWindowSize(ImVec2(380, 0), ImGuiCond_Appearing);
    if (ImGui::BeginPopupModal("Stack Write", &ctx.stackWriteOpen,
                                ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextColored(ImVec4(0.55f, 0.78f, 1.0f, 1.0f), "%s", ctx.stackWriteLabel);
        ImGui::TextDisabled("RSP = 0x%llx, target = RSP + 0x%llx = 0x%llx",
                            (unsigned long long)ctx.state.registers.rsp,
                            (unsigned long long)ctx.stackWriteOffset,
                            (unsigned long long)(ctx.state.registers.rsp + ctx.stackWriteOffset));
        ImGui::Separator();
        ImGui::Text("Value (hex):");
        ImGui::SameLine();
        ImGui::PushItemWidth(-1);
        bool submit = ImGui::InputText("##stkval", ctx.stackWriteBuf, sizeof(ctx.stackWriteBuf),
                                        ImGuiInputTextFlags_CharsHexadecimal |
                                            ImGuiInputTextFlags_EnterReturnsTrue);
        ImGui::PopItemWidth();
        if (ImGui::Button("Write", ImVec2(100, 0)) || submit) {
            uint64_t val = std::strtoull(ctx.stackWriteBuf, nullptr, 16);
            uint64_t addr = ctx.state.registers.rsp + ctx.stackWriteOffset;
            Command c;
            c.type = CommandType::WriteMemory;
            c.address = addr;
            c.bytes.resize(8);
            std::memcpy(c.bytes.data(), &val, 8);
            ctx.commands.push(c);
            ctx.stackWriteOpen = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::SameLine();
        if (ImGui::Button("Cancel", ImVec2(80, 0))) {
            ctx.stackWriteOpen = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }

    ImGui::End();
}

} // namespace x64dbgr
