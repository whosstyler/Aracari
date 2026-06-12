#include "gui/app.h"

#include <fmt/format.h>

#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColTid = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
const ImVec4 kColName = ImVec4(0.85f, 0.85f, 0.88f, 1.0f);
const ImVec4 kColState = ImVec4(0.55f, 0.78f, 1.00f, 1.0f);
const ImVec4 kColMain = ImVec4(0.55f, 1.00f, 0.55f, 1.0f);

} // namespace

void drawThreadsView(GuiContext& ctx) {
    ImGui::Begin("Threads");

    if (ctx.state.threadList.empty()) {
        ImGui::TextDisabled(ctx.state.launched ? "No threads found."
                                               : "No target launched.");
        ImGui::End();
        return;
    }

    ImGui::TextDisabled("%zu thread(s)", ctx.state.threadList.size());

    if (ImGui::BeginTable("threads", 3,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("TID", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthFixed, 150.0f);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();

        for (int i = 0; i < (int)ctx.state.threadList.size(); ++i) {
            const auto& t = ctx.state.threadList[i];
            ImGui::TableNextRow();
            ImGui::PushID(i);

            bool isMain = (t.tid == ctx.state.pid);

            ImGui::TableSetColumnIndex(0);
            ImGui::TextColored(isMain ? kColMain : kColTid, "%d%s",
                               t.tid, isMain ? " *" : "");

            ImGui::TableSetColumnIndex(1);
            ImGui::TextColored(kColName, "%s", t.name.c_str());

            ImGui::TableSetColumnIndex(2);
            ImGui::TextColored(kColState, "%s", t.state.c_str());

            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    ImGui::End();
}

} // namespace x64dbgr
