#include "gui/app.h"

#include <cctype>
#include <cstdlib>

#include <fmt/format.h>

#include "imgui.h"

namespace x64dbgr {

// Hex + ASCII memory dump of the stack window, styled like x64dbg's dump pane.
// Double-clicking a hex byte opens an inline editor that patches that byte.
void drawDumpView(GuiContext& ctx) {
    ImGui::Begin("Dump");

    const auto& bytes = ctx.state.stackWindow;
    if (!ctx.state.launched || bytes.empty()) {
        ImGui::TextDisabled(ctx.state.exited ? "Process exited." : "No target launched.");
        ImGui::End();
        return;
    }

    const uint64_t base = ctx.state.stackBase;
    constexpr size_t kPerRow = 16;

    const ImVec4 colAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
    const ImVec4 colHex = ImVec4(0.82f, 0.82f, 0.85f, 1.0f);
    const ImVec4 colAscii = ImVec4(0.60f, 0.80f, 0.60f, 1.0f);

    ImGui::TextDisabled("(double-click a byte to edit) base 0x%llx", (unsigned long long) base);

    ImGui::PushStyleVar(ImGuiStyleVar_CellPadding, ImVec2(6, 1));
    if (ImGui::BeginTable("dump", 3,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg)) {
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 130.0f);
        ImGui::TableSetupColumn("Hex", ImGuiTableColumnFlags_WidthFixed, 420.0f);
        ImGui::TableSetupColumn("ASCII", ImGuiTableColumnFlags_WidthStretch);

        for (size_t row = 0; row * kPerRow < bytes.size(); ++row) {
            size_t offset = row * kPerRow;
            ImGui::TableNextRow();

            ImGui::TableSetColumnIndex(0);
            ImGui::TextColored(colAddr, "%012llx", (unsigned long long) (base + offset));

            // Hex cells (each individually double-click editable).
            ImGui::TableSetColumnIndex(1);
            std::string ascii;
            for (size_t i = 0; i < kPerRow && offset + i < bytes.size(); ++i) {
                uint8_t b = bytes[offset + i];
                ascii += (std::isprint(b) ? (char) b : '.');

                ImGui::PushID((int) (offset + i));
                if (i > 0) {
                    ImGui::SameLine(0.0f, 6.0f);
                }
                ImGui::TextColored(colHex, "%02X", b);
                uint64_t addr = base + offset + i;
                std::string popupId = "ed";
                if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0)) {
                    std::snprintf(ctx.editBuf, sizeof(ctx.editBuf), "%02X", b);
                    ImGui::OpenPopup(popupId.c_str());
                }
                if (ImGui::BeginPopup(popupId.c_str())) {
                    ImGui::TextDisabled("Set byte 0x%llx:", (unsigned long long) addr);
                    ImGui::SetKeyboardFocusHere();
                    if (ImGui::InputText("##b", ctx.editBuf, sizeof(ctx.editBuf),
                                         ImGuiInputTextFlags_EnterReturnsTrue |
                                             ImGuiInputTextFlags_CharsHexadecimal)) {
                        Command cmd;
                        cmd.type = CommandType::WriteMemory;
                        cmd.address = addr;
                        cmd.bytes = {(uint8_t) std::strtoul(ctx.editBuf, nullptr, 16)};
                        ctx.commands.push(cmd);
                        ctx.editBuf[0] = '\0';
                        ImGui::CloseCurrentPopup();
                    }
                    ImGui::EndPopup();
                }
                ImGui::PopID();
            }

            ImGui::TableSetColumnIndex(2);
            ImGui::TextColored(colAscii, "%s", ascii.c_str());
        }
        ImGui::EndTable();
    }
    ImGui::PopStyleVar();

    ImGui::End();
}

} // namespace x64dbgr
