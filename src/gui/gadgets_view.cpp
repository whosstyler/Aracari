#include "gui/app.h"

#include <algorithm>
#include <cctype>

#include <fmt/format.h>

#include "core/gadget_scanner.h"
#include "core/memory.h"
#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
const ImVec4 kColDisasm = ImVec4(0.85f, 0.85f, 0.88f, 1.0f);
const ImVec4 kColBytes = ImVec4(0.55f, 0.55f, 0.57f, 1.0f);
const ImVec4 kColModule = ImVec4(0.55f, 0.55f, 0.57f, 1.0f);
const ImVec4 kColPop = ImVec4(0.55f, 0.78f, 1.00f, 1.0f);
const ImVec4 kColSyscall = ImVec4(0.95f, 0.55f, 0.55f, 1.0f);
const ImVec4 kColXchg = ImVec4(0.95f, 0.75f, 0.35f, 1.0f);

bool ciContains(const std::string& hay, const std::string& needle) {
    if (needle.empty()) return true;
    auto it = std::search(hay.begin(), hay.end(), needle.begin(), needle.end(),
                          [](char a, char b) {
                              return std::tolower((unsigned char)a) ==
                                     std::tolower((unsigned char)b);
                          });
    return it != hay.end();
}

ImVec4 gadgetColor(const std::string& disasm) {
    if (disasm.find("pop") != std::string::npos) return kColPop;
    if (disasm.find("syscall") != std::string::npos) return kColSyscall;
    if (disasm.find("int") != std::string::npos) return kColSyscall;
    if (disasm.find("xchg") != std::string::npos) return kColXchg;
    if (disasm.find("mov") != std::string::npos) return kColXchg;
    return kColDisasm;
}

} // namespace

void drawGadgetsView(GuiContext& ctx) {
    ImGui::Begin("Gadgets");

    // Scan button.
    bool canScan = ctx.state.launched && !ctx.state.running && !ctx.state.exited &&
                   ctx.state.pid > 0;

    if (!canScan) ImGui::BeginDisabled();
    bool doScan = ImGui::Button("Scan for gadgets");
    if (!canScan) ImGui::EndDisabled();

    ImGui::SameLine();
    static bool scanRunning = false;
    if (doScan && canScan && !scanRunning) {
        scanRunning = true;
    }

    // Run the scan (it's synchronous — runs on the GUI thread for simplicity).
    // For large processes this takes a few seconds.
    if (scanRunning && ctx.state.pid > 0 && ctx.state.memoryMap) {
        Memory mem(ctx.state.pid);
        ctx.gadgets = GadgetScanner::scan(mem, *ctx.state.memoryMap);
        scanRunning = false;
    }

    if (ctx.gadgets.empty()) {
        if (ctx.state.launched)
            ImGui::TextDisabled("Click 'Scan for gadgets' to search executable memory.");
        else
            ImGui::TextDisabled("No target launched.");
        ImGui::End();
        return;
    }

    // Filter bar.
    static char gadgetFilter[128] = {};
    ImGui::SameLine();
    ImGui::PushItemWidth(300);
    ImGui::InputTextWithHint("##gfilt", "filter (e.g. pop rdi, syscall, xchg)",
                             gadgetFilter, sizeof(gadgetFilter));
    ImGui::PopItemWidth();

    // Quick-filter buttons.
    ImGui::SameLine();
    if (ImGui::SmallButton("pop")) {
        std::snprintf(gadgetFilter, sizeof(gadgetFilter), "pop");
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("syscall")) {
        std::snprintf(gadgetFilter, sizeof(gadgetFilter), "syscall");
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("xchg")) {
        std::snprintf(gadgetFilter, sizeof(gadgetFilter), "xchg");
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("mov rsp")) {
        std::snprintf(gadgetFilter, sizeof(gadgetFilter), "mov rsp");
    }
    ImGui::SameLine();
    if (ImGui::SmallButton("all")) {
        gadgetFilter[0] = '\0';
    }

    // Build filtered view.
    std::string filter = gadgetFilter;
    std::vector<const Gadget*> shown;
    shown.reserve(ctx.gadgets.size());
    for (const auto& g : ctx.gadgets) {
        if (ciContains(g.disasm, filter) || ciContains(g.module, filter)) {
            shown.push_back(&g);
        }
    }
    ImGui::TextDisabled("%zu / %zu gadgets", shown.size(), ctx.gadgets.size());

    if (ImGui::BeginTable("gadgets", 4,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable |
                              ImGuiTableFlags_Sortable)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("Gadget", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 160.0f);
        ImGui::TableSetupColumn("Module", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper;
        clipper.Begin((int)shown.size());
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const Gadget& g = *shown[i];
                ImGui::TableNextRow();
                ImGui::PushID(i);

                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable("##row", false,
                                      ImGuiSelectableFlags_SpanAllColumns |
                                          ImGuiSelectableFlags_AllowOverlap)) {
                }
                if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0)) {
                    ctx.disasmFollow = false;
                    ctx.disasmGotoAddr = g.address;
                }
                if (ImGui::BeginPopupContextItem("gadctx")) {
                    if (ImGui::MenuItem("Goto in disassembly")) {
                        ctx.disasmFollow = false;
                        ctx.disasmGotoAddr = g.address;
                    }
                    if (ImGui::MenuItem("Spoof return to this gadget")) {
                        Memory mem(ctx.state.pid);
                        uint64_t val = g.address;
                        mem.write(ctx.state.registers.rsp, &val, 8);
                    }
                    if (ImGui::MenuItem("Set RIP here")) {
                        Command c;
                        c.type = CommandType::SetRegister;
                        c.text = "rip";
                        c.value = g.address;
                        ctx.commands.push(c);
                    }
                    if (ImGui::MenuItem("Push onto stack")) {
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
                        uint64_t val = g.address;
                        std::memcpy(c2.bytes.data(), &val, 8);
                        ctx.commands.push(c2);
                    }
                    if (ImGui::MenuItem("Copy address")) {
                        ImGui::SetClipboardText(fmt::format("0x{:x}", g.address).c_str());
                    }
                    if (ImGui::MenuItem("Copy gadget line")) {
                        ImGui::SetClipboardText(
                            fmt::format("0x{:x} : {}", g.address, g.disasm).c_str());
                    }
                    ImGui::EndPopup();
                }
                ImGui::SameLine();
                ImGui::TextColored(kColAddr, "%012llx", (unsigned long long)g.address);

                ImGui::TableSetColumnIndex(1);
                ImGui::TextColored(gadgetColor(g.disasm), "%s", g.disasm.c_str());

                ImGui::TableSetColumnIndex(2);
                ImGui::TextColored(kColBytes, "%s", g.bytes.c_str());

                ImGui::TableSetColumnIndex(3);
                ImGui::TextColored(kColModule, "%s", g.module.c_str());

                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    }

    ImGui::End();
}

} // namespace x64dbgr
