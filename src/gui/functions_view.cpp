#include "gui/app.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <string>
#include <vector>

#include <fmt/format.h>

#include "core/memory.h"
#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
const ImVec4 kColName = ImVec4(0.85f, 0.85f, 0.88f, 1.0f);
const ImVec4 kColModule = ImVec4(0.55f, 0.55f, 0.57f, 1.0f);
const ImVec4 kColHook = ImVec4(0.95f, 0.75f, 0.35f, 1.0f);

bool containsCaseInsensitive(const std::string& haystack, const std::string& needle) {
    if (needle.empty()) {
        return true;
    }
    auto it = std::search(haystack.begin(), haystack.end(), needle.begin(), needle.end(),
                          [](char a, char b) {
                              return std::tolower((unsigned char) a) ==
                                     std::tolower((unsigned char) b);
                          });
    return it != haystack.end();
}

} // namespace

void GuiContext::openHookEditor(uint64_t addr, const std::string& name,
                                const std::string& existing) {
    hookEditorAddr = addr;
    std::snprintf(hookEditorName, sizeof(hookEditorName), "%s",
                  name.empty() ? fmt::format("0x{:x}", addr).c_str() : name.c_str());
    if (!existing.empty()) {
        std::snprintf(hookEditorBuf, sizeof(hookEditorBuf), "%s", existing.c_str());
    } else {
        std::string tmpl = fmt::format(
            "-- Hook @ {}\n"
            "-- API: regs / mem / sym / mod / stack / patch / bp / arg / ret / cont / pause\n"
            "-- Spoof return:  stack.spoof(0xdeadbeef)  or  ret(0xdeadbeef)\n"
            "-- Stack R/W:     stack.read(0) / stack.write(0, val) / stack.push(val) / stack.pop()\n"
            "-- ROP chain:     stack.chain({{gadget1, gadget2, gadget3}})\n"
            "-- Patch:         patch.nop(addr, len) / patch.int3(addr, len) / patch.bytes(addr, 'CC 90')\n"
            "log(string.format(\"%s  rdi=0x%x\", sym.resolve(regs.rip), arg(1)))\n"
            "cont()  -- resume silently; delete to break into the debugger\n",
            hookEditorName);
        std::snprintf(hookEditorBuf, sizeof(hookEditorBuf), "%s", tmpl.c_str());
    }
    hookEditorFocus = true;
    hookEditorOpen = true;
}

void drawHookEditor(GuiContext& ctx) {
    if (ctx.hookEditorFocus) {
        ImGui::OpenPopup("Hook Editor");
        ctx.hookEditorFocus = false;
    }

    ImGui::SetNextWindowSize(ImVec2(640, 420), ImGuiCond_Appearing);
    if (!ImGui::BeginPopupModal("Hook Editor", &ctx.hookEditorOpen)) {
        return;
    }

    ImGui::TextColored(kColHook, "Hook @ %s  (0x%llx)", ctx.hookEditorName,
                       (unsigned long long) ctx.hookEditorAddr);
    ImGui::TextDisabled("Lua runs on every hit. Call cont() to auto-resume, pause() to break.");
    ImGui::Separator();

    ImVec2 avail = ImGui::GetContentRegionAvail();
    avail.y -= ImGui::GetFrameHeightWithSpacing() + 4.0f;
    ImGui::InputTextMultiline("##hooksrc", ctx.hookEditorBuf, sizeof(ctx.hookEditorBuf), avail,
                              ImGuiInputTextFlags_AllowTabInput);

    if (ImGui::Button("Install / Update", ImVec2(140, 0))) {
        Command c;
        c.type = CommandType::SetHook;
        c.address = ctx.hookEditorAddr;
        c.text = ctx.hookEditorBuf;
        ctx.commands.push(c);
        ctx.hookEditorOpen = false;
        ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    if (ImGui::Button("Remove hook", ImVec2(120, 0))) {
        Command c;
        c.type = CommandType::RemoveHook;
        c.address = ctx.hookEditorAddr;
        ctx.commands.push(c);
        ctx.hookEditorOpen = false;
        ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(80, 0))) {
        ctx.hookEditorOpen = false;
        ImGui::CloseCurrentPopup();
    }

    ImGui::EndPopup();
}

void drawFunctionsView(GuiContext& ctx) {
    ImGui::Begin("Functions");

    if (!ctx.state.symbols || ctx.state.symbols->functions().empty()) {
        ImGui::TextDisabled(ctx.state.launched ? "No function symbols found."
                                               : "No target launched.");
        ImGui::End();
        return;
    }

    const auto& funcs = ctx.state.symbols->functions();

    ImGui::PushItemWidth(-1.0f);
    ImGui::InputTextWithHint("##funcfilter", "filter functions (e.g. malloc, str)",
                             ctx.funcFilter, sizeof(ctx.funcFilter));
    ImGui::PopItemWidth();

    // Build the filtered view.
    std::string filter = ctx.funcFilter;
    std::vector<const FunctionSymbol*> shown;
    shown.reserve(funcs.size());
    for (const auto& f : funcs) {
        if (containsCaseInsensitive(f.name, filter)) {
            shown.push_back(&f);
        }
    }

    ImGui::TextDisabled("%zu / %zu functions", shown.size(), funcs.size());

    auto hasHook = [&](uint64_t addr) {
        return std::binary_search(ctx.state.hookBreakpoints.begin(),
                                  ctx.state.hookBreakpoints.end(), addr);
    };
    auto hasBp = [&](uint64_t addr) {
        return std::binary_search(ctx.state.breakpoints.begin(), ctx.state.breakpoints.end(),
                                  addr);
    };

    if (ImGui::BeginTable("functions", 4,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Module", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("", ImGuiTableColumnFlags_WidthFixed, 40.0f);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper;
        clipper.Begin((int) shown.size());
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const FunctionSymbol& f = *shown[i];
                ImGui::TableNextRow();
                ImGui::PushID(i);

                ImGui::TableSetColumnIndex(0);
                // Row-spanning selectable underlays the columns; the address text
                // is then drawn on top of it.
                if (ImGui::Selectable("##row", false,
                                      ImGuiSelectableFlags_SpanAllColumns |
                                          ImGuiSelectableFlags_AllowOverlap)) {
                }
                if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0)) {
                    ctx.openFuncDisasm(f.address, f.name, f.module);
                }
                if (ImGui::BeginPopupContextItem("fnctx")) {
                    if (ImGui::MenuItem("Show disassembly")) {
                        ctx.openFuncDisasm(f.address, f.name, f.module);
                    }
                    if (ImGui::MenuItem("Goto in main view")) {
                        ctx.disasmFollow = false;
                        ctx.disasmGotoAddr = f.address;
                    }
                    ImGui::Separator();
                    bool live = ctx.state.launched && !ctx.state.running &&
                                !ctx.state.exited && ctx.state.pid > 0;
                    if (!live) ImGui::BeginDisabled();
                    if (ImGui::MenuItem("Spoof return to here")) {
                        Memory mem(ctx.state.pid);
                        uint64_t val = f.address;
                        mem.write(ctx.state.registers.rsp, &val, 8);
                    }
                    if (ImGui::MenuItem("Set RIP here")) {
                        Command c;
                        c.type = CommandType::SetRegister;
                        c.text = "rip";
                        c.value = f.address;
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
                        uint64_t val = f.address;
                        std::memcpy(c2.bytes.data(), &val, 8);
                        ctx.commands.push(c2);
                    }
                    if (!live) ImGui::EndDisabled();
                    ImGui::Separator();
                    if (ImGui::MenuItem("Toggle breakpoint")) {
                        Command c;
                        c.type = CommandType::ToggleBreakpoint;
                        c.address = f.address;
                        ctx.commands.push(c);
                    }
                    if (ImGui::MenuItem("Toggle hardware breakpoint")) {
                        Command c;
                        c.type = CommandType::ToggleHardwareBreakpoint;
                        c.address = f.address;
                        ctx.commands.push(c);
                    }
                    ImGui::Separator();
                    if (ImGui::MenuItem(hasHook(f.address) ? "Edit hook..." : "Set hook...")) {
                        ctx.openHookEditor(f.address, f.name, std::string{});
                    }
                    if (hasHook(f.address) && ImGui::MenuItem("Remove hook")) {
                        Command c;
                        c.type = CommandType::RemoveHook;
                        c.address = f.address;
                        ctx.commands.push(c);
                    }
                    ImGui::EndPopup();
                }
                ImGui::SameLine();
                ImGui::TextColored(kColAddr, "%012llx", (unsigned long long) f.address);

                ImGui::TableSetColumnIndex(1);
                ImGui::TextColored(kColName, "%s", f.name.c_str());

                ImGui::TableSetColumnIndex(2);
                ImGui::TextColored(kColModule, "%s", f.module.c_str());

                ImGui::TableSetColumnIndex(3);
                if (hasHook(f.address)) {
                    ImGui::TextColored(kColHook, "H");
                } else if (hasBp(f.address)) {
                    ImGui::TextColored(ImVec4(0.95f, 0.30f, 0.30f, 1.0f), "B");
                }

                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    }

    ImGui::End();
}

} // namespace x64dbgr
