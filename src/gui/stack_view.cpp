#include "gui/app.h"

#include <cstring>

#include "imgui.h"

namespace x64dbgr {

void drawStackView(GuiContext& ctx) {
    ImGui::Begin("Stack");

    const auto& win = ctx.state.stackWindow;
    if (!ctx.state.launched || win.empty()) {
        ImGui::TextDisabled(ctx.state.exited ? "Process exited." : "No target launched.");
        ImGui::End();
        return;
    }

    const uint64_t base = ctx.state.stackBase;
    const uint64_t rsp = ctx.state.registers.rsp;

    ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(6, 1));
    if (ImGui::BeginTable("stack", 2,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupColumn("Value", ImGuiTableColumnFlags_WidthStretch);

        size_t count = win.size() / sizeof(uint64_t);
        for (size_t i = 0; i < count; ++i) {
            uint64_t addr = base + i * sizeof(uint64_t);
            uint64_t value = 0;
            std::memcpy(&value, win.data() + i * sizeof(uint64_t), sizeof(uint64_t));

            ImGui::TableNextRow();
            const bool atRsp = addr == rsp;
            if (atRsp) {
                ImGui::TableSetBgColor(ImGuiTableBgTarget_RowBg0,
                                       ImGui::GetColorU32(ImVec4(0.16f, 0.34f, 0.18f, 0.90f)));
            }

            ImGui::TableSetColumnIndex(0);
            ImGui::TextColored(ImVec4(0.45f, 0.62f, 0.85f, 1.0f), "%s%012llx",
                               atRsp ? "> " : "  ", (unsigned long long) addr);

            ImGui::TableSetColumnIndex(1);
            ImGui::TextColored(value == 0 ? ImVec4(0.50f, 0.50f, 0.52f, 1.0f)
                                          : ImVec4(0.86f, 0.86f, 0.88f, 1.0f),
                               "%016llX", (unsigned long long) value);
        }
        ImGui::EndTable();
    }
    ImGui::PopStyleVar();

    ImGui::End();
}

} // namespace x64dbgr
