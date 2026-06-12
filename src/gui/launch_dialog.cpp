#include "gui/app.h"

#include <cstring>
#include <sstream>
#include <string>

#include "imgui.h"

namespace x64dbgr {

void drawLaunchDialog(GuiContext& ctx) {
    if (ctx.launchDialogFocus) {
        ImGui::OpenPopup("Launch Configuration");
        ctx.launchDialogFocus = false;
    }

    ImVec2 center = ImGui::GetMainViewport()->GetCenter();
    ImGui::SetNextWindowPos(center, ImGuiCond_Appearing, ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(520, 0), ImGuiCond_Appearing);

    if (!ImGui::BeginPopupModal("Launch Configuration", &ctx.launchDialogOpen,
                                ImGuiWindowFlags_AlwaysAutoResize)) {
        return;
    }

    // File path
    ImGui::TextColored(ImVec4(0.55f, 0.80f, 1.0f, 1.0f), "Executable");
    ImGui::SetNextItemWidth(-1);
    ImGui::InputText("##path", ctx.launchPath, sizeof(ctx.launchPath),
                     ImGuiInputTextFlags_ReadOnly);

    ImGui::Spacing();

    // Arguments
    ImGui::TextColored(ImVec4(0.55f, 0.80f, 1.0f, 1.0f), "Arguments");
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##args", "e.g. --flag value", ctx.launchArgs,
                             sizeof(ctx.launchArgs));

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    // Emulator toggle
    ImGui::Checkbox("Use Emulator (Unicorn)", &ctx.launchUseEmulator);
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip(
            "Run the binary under CPU emulation instead of ptrace.\n"
            "Enables anti-anti-debug: RDTSC spoofing, CPUID masking,\n"
            "invisible single-stepping, instruction/syscall tracing.");
    }

    // Override options (only shown when emulator is checked)
    if (ctx.launchUseEmulator) {
        ImGui::Indent(20.0f);
        ImGui::Spacing();

        ImGui::TextColored(ImVec4(0.85f, 0.75f, 0.35f, 1.0f), "Emulator Configuration");
        ImGui::Spacing();

        ImGui::Checkbox("RDTSC Spoofing", &ctx.launchRdtscSpoof);
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("Return fake monotonic TSC values with small deltas.\nDefeats RDTSC-based timing checks.");

        ImGui::Checkbox("Instruction Tracing", &ctx.launchTrace);
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("Log every executed instruction address and bytes.\nViewable in the Emulator panel.");

        ImGui::Checkbox("Syscall Tracing", &ctx.launchSyscallTrace);
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("Log every syscall with arguments and return values.\nViewable in the Emulator panel.");

        ImGui::Unindent(20.0f);
    }

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    // Buttons
    float buttonWidth = 100.0f;
    float spacing = ImGui::GetStyle().ItemSpacing.x;
    float totalWidth = buttonWidth * 3 + spacing * 2;
    ImGui::SetCursorPosX((ImGui::GetWindowSize().x - totalWidth) * 0.5f);

    auto parseArgs = [&]() {
        std::vector<std::string> args;
        std::istringstream iss(ctx.launchArgs);
        std::string tok;
        while (iss >> tok) args.push_back(tok);
        return args;
    };

    if (ImGui::Button("Launch", ImVec2(buttonWidth, 0))) {
        auto args = parseArgs();

        if (ctx.launchUseEmulator) {
            Command cmd;
            cmd.type = CommandType::EmulateRun;
            cmd.path = ctx.launchPath;
            cmd.args = args;
            ctx.commands.push(cmd);

            if (!ctx.launchRdtscSpoof) {
                Command c;
                c.type = CommandType::EmuConfig;
                c.text = "rdtsc off";
                ctx.commands.push(c);
            }
            if (ctx.launchTrace) {
                Command c;
                c.type = CommandType::EmuConfig;
                c.text = "trace on";
                ctx.commands.push(c);
            }
            if (ctx.launchSyscallTrace) {
                Command c;
                c.type = CommandType::EmuConfig;
                c.text = "syscall on";
                ctx.commands.push(c);
            }
        } else {
            Command cmd;
            cmd.type = CommandType::Launch;
            cmd.path = ctx.launchPath;
            cmd.args = args;
            ctx.commands.push(cmd);
        }

        ctx.launchDialogOpen = false;
        ImGui::CloseCurrentPopup();
    }

    ImGui::SameLine();

    if (ImGui::Button("Analyze", ImVec2(buttonWidth, 0))) {
        auto args = parseArgs();
        Command cmd;
        cmd.type = CommandType::EmuAnalyze;
        cmd.path = ctx.launchPath;
        cmd.args = args;
        ctx.commands.push(cmd);

        ctx.launchDialogOpen = false;
        ImGui::CloseCurrentPopup();
    }
    if (ImGui::IsItemHovered()) {
        ImGui::SetTooltip(
            "Run the binary to completion under emulation,\n"
            "then show a behavior report: files accessed,\n"
            "anti-debug tricks, I/O, memory maps, syscalls.");
    }

    ImGui::SameLine();

    if (ImGui::Button("Cancel", ImVec2(buttonWidth, 0))) {
        ctx.launchDialogOpen = false;
        ImGui::CloseCurrentPopup();
    }

    ImGui::EndPopup();
}

} // namespace x64dbgr
