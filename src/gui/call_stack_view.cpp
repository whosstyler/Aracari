#include "gui/app.h"

#include "imgui.h"

namespace x64dbgr {

// Frame-pointer-based backtrace published by the engine. Click a frame's
// address to navigate the disassembly view there.
void drawCallStackView(GuiContext& ctx) {
    ImGui::Begin("Call Stack");

    if (!ctx.state.launched || ctx.state.callStack.empty()) {
        ImGui::TextDisabled(ctx.state.exited ? "Process exited." : "No target launched.");
        ImGui::End();
        return;
    }

    const ImVec4 colIdx = ImVec4(0.62f, 0.62f, 0.65f, 1.0f);
    const ImVec4 colAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
    const ImVec4 colSym = ImVec4(0.55f, 0.82f, 0.78f, 1.0f);

    if (ImGui::BeginTable("callstack", 3,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_RowBg |
                              ImGuiTableFlags_ScrollY)) {
        ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 28.0f);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 130.0f);
        ImGui::TableSetupColumn("Symbol", ImGuiTableColumnFlags_WidthStretch);

        for (size_t i = 0; i < ctx.state.callStack.size(); ++i) {
            const auto& f = ctx.state.callStack[i];
            ImGui::TableNextRow();

            ImGui::TableSetColumnIndex(0);
            ImGui::TextColored(colIdx, "%zu", i);

            ImGui::TableSetColumnIndex(1);
            ImGui::PushID((int) i);
            char label[32];
            std::snprintf(label, sizeof(label), "%012llx", (unsigned long long) f.pc);
            ImGui::PushStyleColor(ImGuiCol_Text, colAddr);
            if (ImGui::Selectable(label, false, ImGuiSelectableFlags_SpanAllColumns)) {
                ctx.disasmFollow = false;
                ctx.disasmGotoAddr = f.pc;
            }
            ImGui::PopStyleColor();
            ImGui::PopID();

            ImGui::TableSetColumnIndex(2);
            ImGui::TextColored(colSym, "%s", f.symbol.empty() ? "?" : f.symbol.c_str());
        }
        ImGui::EndTable();
    }

    ImGui::End();
}

} // namespace x64dbgr
