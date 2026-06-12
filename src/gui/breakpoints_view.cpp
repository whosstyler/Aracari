#include "gui/app.h"

#include <fmt/format.h>

#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
const ImVec4 kColSoftware = ImVec4(0.95f, 0.40f, 0.40f, 1.0f);
const ImVec4 kColHardware = ImVec4(0.65f, 0.45f, 0.95f, 1.0f);
const ImVec4 kColHook = ImVec4(0.95f, 0.75f, 0.35f, 1.0f);
const ImVec4 kColSymbol = ImVec4(0.85f, 0.85f, 0.88f, 1.0f);
const ImVec4 kColCond = ImVec4(0.55f, 0.78f, 1.00f, 1.0f);

} // namespace

void drawBreakpointsView(GuiContext& ctx) {
    ImGui::Begin("Breakpoints");

    const auto& bps = ctx.state.breakpointDetails;
    if (bps.empty()) {
        ImGui::TextDisabled(ctx.state.launched ? "No breakpoints set."
                                               : "No target launched.");
        ImGui::End();
        return;
    }

    ImGui::TextDisabled("%zu breakpoint(s)", bps.size());

    if (ImGui::BeginTable("bptable", 5,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Type", ImGuiTableColumnFlags_WidthFixed, 70.0f);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("Symbol", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Condition", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("##actions", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();

        for (int i = 0; i < (int)bps.size(); ++i) {
            const auto& bp = bps[i];
            ImGui::TableNextRow();
            ImGui::PushID(i);

            // Type
            ImGui::TableSetColumnIndex(0);
            const char* typeStr = "SW";
            ImVec4 typeCol = kColSoftware;
            if (bp.type == DebuggeeState::BreakpointInfo::Hardware) {
                typeStr = "HW";
                typeCol = kColHardware;
            } else if (bp.type == DebuggeeState::BreakpointInfo::Hook) {
                typeStr = "Hook";
                typeCol = kColHook;
            }
            ImGui::TextColored(typeCol, "%s", typeStr);

            // Address
            ImGui::TableSetColumnIndex(1);
            ImGui::TextColored(kColAddr, "%012llx", (unsigned long long)bp.address);

            // Symbol
            ImGui::TableSetColumnIndex(2);
            ImGui::TextColored(kColSymbol, "%s",
                               bp.symbol.empty() ? "(unknown)" : bp.symbol.c_str());

            // Condition
            ImGui::TableSetColumnIndex(3);
            if (!bp.condition.empty()) {
                ImGui::TextColored(kColCond, "%s", bp.condition.c_str());
            }

            // Actions
            ImGui::TableSetColumnIndex(4);
            if (ImGui::SmallButton("Goto")) {
                ctx.disasmFollow = false;
                ctx.disasmGotoAddr = bp.address;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton("Del")) {
                Command cmd;
                if (bp.type == DebuggeeState::BreakpointInfo::Hardware)
                    cmd.type = CommandType::ToggleHardwareBreakpoint;
                else if (bp.type == DebuggeeState::BreakpointInfo::Hook)
                    cmd.type = CommandType::RemoveHook;
                else
                    cmd.type = CommandType::RemoveBreakpoint;
                cmd.address = bp.address;
                ctx.commands.push(cmd);
            }

            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    ImGui::End();
}

} // namespace x64dbgr
