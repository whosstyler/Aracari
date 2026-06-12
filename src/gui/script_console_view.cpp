#include "gui/app.h"

#include <string>

#include "imgui.h"

namespace x64dbgr {

void drawScriptConsoleView(GuiContext& ctx) {
    ImGui::Begin("Script Console");

    float footer = ImGui::GetFrameHeightWithSpacing() + 4.0f;
    ImGui::BeginChild("console_scroll", ImVec2(0, -footer), true,
                      ImGuiWindowFlags_HorizontalScrollbar);
    for (const auto& line : ctx.state.scriptLog) {
        ImVec4 col = ImVec4(0.80f, 0.80f, 0.82f, 1.0f);
        if (line.rfind("> ", 0) == 0) {
            col = ImVec4(0.55f, 0.80f, 1.0f, 1.0f); // input echo
        } else if (line.rfind("error", 0) == 0) {
            col = ImVec4(0.95f, 0.45f, 0.45f, 1.0f);
        } else if (line.rfind("[hook", 0) == 0) {
            col = ImVec4(0.95f, 0.75f, 0.35f, 1.0f);
        }
        ImGui::TextColored(col, "%s", line.c_str());
    }
    if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 1.0f) {
        ImGui::SetScrollHereY(1.0f);
    }
    ImGui::EndChild();

    ImGui::TextColored(ImVec4(0.62f, 0.62f, 0.65f, 1.0f), "lua>");
    ImGui::SameLine();
    ImGui::PushItemWidth(-1.0f);
    bool submitted = ImGui::InputTextWithHint(
        "##luaconsole", "e.g. log(sym.resolve(regs.rip))  or  regs.rax = 0",
        ctx.consoleInput, sizeof(ctx.consoleInput), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::PopItemWidth();

    if (submitted && ctx.consoleInput[0] != '\0') {
        Command c;
        c.type = CommandType::RunScript;
        c.text = ctx.consoleInput;
        ctx.commands.push(c);
        ctx.consoleInput[0] = '\0';
        ImGui::SetKeyboardFocusHere(-1);
    }

    ImGui::End();
}

} // namespace x64dbgr
