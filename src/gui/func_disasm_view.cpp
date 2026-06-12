#include "gui/app.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <unordered_set>

#include <fmt/format.h>

#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
const ImVec4 kColBytes = ImVec4(0.55f, 0.55f, 0.57f, 1.0f);
const ImVec4 kColMnemonic = ImVec4(0.85f, 0.85f, 0.88f, 1.0f);
const ImVec4 kColBranch = ImVec4(0.95f, 0.80f, 0.40f, 1.0f);
const ImVec4 kColRet = ImVec4(0.95f, 0.55f, 0.85f, 1.0f);
const ImVec4 kColReg = ImVec4(0.55f, 0.78f, 1.00f, 1.0f);
const ImVec4 kColImm = ImVec4(0.80f, 0.68f, 0.45f, 1.0f);
const ImVec4 kColPunct = ImVec4(0.70f, 0.70f, 0.72f, 1.0f);
const ImVec4 kColComment = ImVec4(0.45f, 0.72f, 0.50f, 1.0f);
const ImVec4 kColHook = ImVec4(0.95f, 0.75f, 0.35f, 1.0f);
const ImVec4 kColLabel = ImVec4(0.55f, 0.78f, 1.00f, 1.0f);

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

void sameLineTight() { ImGui::SameLine(0.0f, 0.0f); }

void drawOps(const std::string& ops) {
    std::string token;
    bool first = true;
    auto flush = [&]() {
        if (token.empty()) return;
        std::string lower = token;
        for (char& ch : lower) ch = (char)std::tolower((unsigned char)ch);
        ImVec4 color = kColMnemonic;
        if (registerNames().count(lower))
            color = kColReg;
        else if (token.size() > 1 && token[0] == '0' && (token[1] == 'x' || token[1] == 'X'))
            color = kColImm;
        else if (std::isdigit((unsigned char)token[0]))
            color = kColImm;
        if (!first) sameLineTight();
        ImGui::TextColored(color, "%s", token.c_str());
        first = false;
        token.clear();
    };
    for (char ch : ops) {
        if (std::isalnum((unsigned char)ch) || ch == '_') {
            token += ch;
        } else {
            flush();
            if (!first) sameLineTight();
            char punct[2] = {ch, '\0'};
            ImGui::TextColored(kColPunct, "%s", punct);
            first = false;
        }
    }
    flush();
}

std::string funcComment(const GuiContext& ctx, const Instruction& insn) {
    if (!ctx.state.symbols) return {};
    if (insn.isCall || (!insn.mnemonic.empty() && insn.mnemonic[0] == 'j')) {
        size_t pos = insn.operands.find("0x");
        if (pos != std::string::npos) {
            uint64_t target = std::strtoull(insn.operands.c_str() + pos, nullptr, 16);
            auto hit = ctx.state.symbols->resolve(target);
            if (hit.found) return hit.display();
        }
    }
    auto self = ctx.state.symbols->resolve(insn.address);
    if (self.found && self.offset == 0) return self.name;
    return {};
}

} // namespace

void GuiContext::openFuncDisasm(uint64_t addr, const std::string& name,
                                const std::string& module) {
    // Focus existing window if already open.
    for (auto& w : funcWindows) {
        if (w.address == addr) {
            w.open = true;
            ImGui::SetWindowFocus(w.title.c_str());
            return;
        }
    }

    FuncDisasmWindow w;
    w.address = addr;
    w.name = name;
    w.module = module;
    w.title = fmt::format("{} [{}]##func_{:x}", name, module, addr);
    w.loaded = false;
    w.open = true;
    funcWindows.push_back(std::move(w));
}

void drawFuncDisasmWindows(GuiContext& ctx) {
    // Remove closed windows.
    ctx.funcWindows.erase(
        std::remove_if(ctx.funcWindows.begin(), ctx.funcWindows.end(),
                        [](const GuiContext::FuncDisasmWindow& w) { return !w.open; }),
        ctx.funcWindows.end());

    for (auto& w : ctx.funcWindows) {
        // Load function bytes on first frame (process must be stopped).
        if (!w.loaded && ctx.state.pid > 0 && !ctx.state.running) {
            // Estimate function size: distance to the next function entry.
            uint64_t funcSize = 0x1000; // 4KB default
            if (ctx.state.symbols) {
                const auto& funcs = ctx.state.symbols->functions();
                auto it = std::lower_bound(
                    funcs.begin(), funcs.end(), w.address,
                    [](const FunctionSymbol& f, uint64_t a) { return f.address < a; });
                if (it != funcs.end() && it->address == w.address) {
                    auto next = it + 1;
                    if (next != funcs.end() && next->address > w.address) {
                        funcSize = next->address - w.address;
                    }
                }
            }
            if (funcSize > 0x4000) funcSize = 0x4000; // cap 16KB

            Memory mem(ctx.state.pid);
            auto bytes = mem.readBuffer(w.address, funcSize);
            if (!bytes.empty()) {
                w.insns = ctx.disasm.decode(bytes.data(), bytes.size(), w.address, 2048);
            }
            w.loaded = true;
        }

        ImGui::SetNextWindowSize(ImVec2(700, 450), ImGuiCond_FirstUseEver);
        if (!ImGui::Begin(w.title.c_str(), &w.open)) {
            ImGui::End();
            continue;
        }

        // Header: function info + action buttons.
        ImGui::TextColored(kColLabel, "%s", w.name.c_str());
        ImGui::SameLine();
        ImGui::TextDisabled("[%s]  0x%llx  (%zu instructions)", w.module.c_str(),
                            (unsigned long long)w.address, w.insns.size());
        ImGui::SameLine(ImGui::GetContentRegionAvail().x - 200);
        if (ImGui::SmallButton("Set hook...")) {
            ctx.openHookEditor(w.address, w.name, std::string{});
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("Goto in main view")) {
            ctx.disasmFollow = false;
            ctx.disasmGotoAddr = w.address;
        }
        ImGui::Separator();

        if (w.insns.empty()) {
            ImGui::TextDisabled("No instructions decoded.");
            ImGui::End();
            continue;
        }

        auto hasBp = [&](uint64_t addr) {
            return std::binary_search(ctx.state.breakpoints.begin(),
                                      ctx.state.breakpoints.end(), addr);
        };
        auto hasHw = [&](uint64_t addr) {
            return std::binary_search(ctx.state.hardwareBreakpoints.begin(),
                                      ctx.state.hardwareBreakpoints.end(), addr);
        };
        auto hasHook = [&](uint64_t addr) {
            return std::binary_search(ctx.state.hookBreakpoints.begin(),
                                      ctx.state.hookBreakpoints.end(), addr);
        };

        const uint64_t rip = ctx.state.registers.rip;

        ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(6, 1));
        if (ImGui::BeginTable("##funcasm", 5,
                              ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                                  ImGuiTableFlags_RowBg)) {
            ImGui::TableSetupColumn("##bp", ImGuiTableColumnFlags_WidthFixed, 26.0f);
            ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 120.0f);
            ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 150.0f);
            ImGui::TableSetupColumn("Disassembly", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableSetupColumn("Comment", ImGuiTableColumnFlags_WidthFixed, 180.0f);

            ImGuiListClipper clipper;
            clipper.Begin((int)w.insns.size());
            while (clipper.Step()) {
                for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                    const Instruction& insn = w.insns[i];
                    ImGui::TableNextRow();

                    bool atRip = insn.address == rip;
                    bool bp = hasBp(insn.address);
                    bool hw = hasHw(insn.address);

                    if (bp || hw) {
                        ImGui::TableSetBgColor(
                            ImGuiTableBgTarget_RowBg0,
                            ImGui::GetColorU32(ImVec4(0.45f, 0.12f, 0.12f, 0.85f)));
                    } else if (atRip) {
                        ImGui::TableSetBgColor(
                            ImGuiTableBgTarget_RowBg0,
                            ImGui::GetColorU32(ImVec4(0.16f, 0.34f, 0.18f, 0.90f)));
                    }

                    // Breakpoint column.
                    ImGui::TableSetColumnIndex(0);
                    ImGui::PushID(i);
                    const char* mark = hw ? "[H]" : bp ? "[*]" : "[ ]";
                    ImVec4 mcol = (bp || hw) ? ImVec4(0.95f, 0.30f, 0.30f, 1.0f)
                                             : ImVec4(0.35f, 0.35f, 0.37f, 1.0f);
                    ImGui::PushStyleColor(ImGuiCol_Text, mcol);
                    if (ImGui::Selectable(mark, false)) {
                        Command cmd;
                        cmd.type = CommandType::ToggleBreakpoint;
                        cmd.address = insn.address;
                        ctx.commands.push(cmd);
                    }
                    ImGui::PopStyleColor();

                    if (ImGui::BeginPopupContextItem("fdbpctx")) {
                        if (ImGui::MenuItem("Toggle breakpoint")) {
                            Command c;
                            c.type = CommandType::ToggleBreakpoint;
                            c.address = insn.address;
                            ctx.commands.push(c);
                        }
                        if (ImGui::MenuItem("Toggle hardware breakpoint")) {
                            Command c;
                            c.type = CommandType::ToggleHardwareBreakpoint;
                            c.address = insn.address;
                            ctx.commands.push(c);
                        }
                        if (ImGui::MenuItem("Set hook...")) {
                            std::string label;
                            if (ctx.state.symbols) {
                                auto hit = ctx.state.symbols->resolve(insn.address);
                                if (hit.found) label = hit.display();
                            }
                            ctx.openHookEditor(insn.address, label, std::string{});
                        }
                        ImGui::EndPopup();
                    }
                    ImGui::PopID();

                    // Address.
                    ImGui::TableSetColumnIndex(1);
                    ImVec4 addrCol = atRip ? ImVec4(0.55f, 1.0f, 0.55f, 1.0f) : kColAddr;
                    ImGui::TextColored(addrCol, "%s%012llx", atRip ? "> " : "  ",
                                       (unsigned long long)insn.address);

                    // Bytes.
                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextColored(kColBytes, "%s", insn.bytes.c_str());

                    // Disassembly.
                    ImGui::TableSetColumnIndex(3);
                    ImVec4 col = kColMnemonic;
                    if (insn.isCall || (!insn.mnemonic.empty() && insn.mnemonic[0] == 'j'))
                        col = kColBranch;
                    else if (insn.mnemonic.rfind("ret", 0) == 0)
                        col = kColRet;
                    ImGui::TextColored(col, "%-7s", insn.mnemonic.c_str());
                    if (!insn.operands.empty()) {
                        ImGui::SameLine(0.0f, 6.0f);
                        drawOps(insn.operands);
                    }

                    // Comment.
                    ImGui::TableSetColumnIndex(4);
                    if (hasHook(insn.address)) {
                        ImGui::TextColored(kColHook, "[hook]");
                        ImGui::SameLine();
                    }
                    std::string comment = funcComment(ctx, insn);
                    if (!comment.empty()) {
                        ImGui::TextColored(kColComment, "%s", comment.c_str());
                    }
                }
            }
            ImGui::EndTable();
        }
        ImGui::PopStyleVar();

        ImGui::End();
    }
}

} // namespace x64dbgr
