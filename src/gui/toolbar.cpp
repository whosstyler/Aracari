#include "gui/app.h"

#include <cstdio>
#include <cstring>
#include <future>
#include <string>

#include "core/process.h"
#include "imgui.h"

namespace x64dbgr {

namespace {

void send(GuiContext& ctx, CommandType type) {
    Command cmd;
    cmd.type = type;
    ctx.commands.push(cmd);
}

std::string openFileDialog() {
    FILE* fp = popen("zenity --file-selection --title='Open Executable' "
                     "--file-filter='All files | *' 2>/dev/null", "r");
    if (!fp) return {};
    char buf[1024];
    std::string result;
    while (fgets(buf, sizeof(buf), fp))
        result += buf;
    int rc = pclose(fp);
    if (rc != 0) return {};
    while (!result.empty() && (result.back() == '\n' || result.back() == '\r'))
        result.pop_back();
    return result;
}

static std::future<std::string> s_fileFuture;

} // namespace

void drawMenuBar(GuiContext& ctx) {
    if (!ImGui::BeginMainMenuBar()) {
        return;
    }

    const bool live = ctx.state.launched && !ctx.state.exited;

    // Check if the file dialog returned a result.
    if (s_fileFuture.valid() &&
        s_fileFuture.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
        std::string path = s_fileFuture.get();
        if (!path.empty()) {
            std::strncpy(ctx.launchPath, path.c_str(), sizeof(ctx.launchPath) - 1);
            ctx.launchPath[sizeof(ctx.launchPath) - 1] = '\0';
            ctx.launchArgs[0] = '\0';
            ctx.launchUseEmulator = false;
            ctx.launchRdtscSpoof = true;
            ctx.launchTrace = false;
            ctx.launchSyscallTrace = false;
            ctx.launchDialogOpen = true;
            ctx.launchDialogFocus = true;
        }
    }

    if (ImGui::BeginMenu("File")) {
        if (ImGui::MenuItem("Open...", "Ctrl+O")) {
            if (!s_fileFuture.valid() ||
                s_fileFuture.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
                s_fileFuture = std::async(std::launch::async, openFileDialog);
            }
        }
        ImGui::Separator();
        if (ImGui::MenuItem("Exit", "Alt+X")) {
            ctx.requestQuit = true;
        }
        ImGui::EndMenu();
    }
    if (ImGui::BeginMenu("Debug")) {
        if (ImGui::MenuItem("Run / Continue", "F5", false, live)) {
            send(ctx, CommandType::Continue);
        }
        if (ImGui::MenuItem("Step into", "F7", false, live)) {
            send(ctx, CommandType::StepInto);
        }
        if (ImGui::MenuItem("Step over", "F8", false, live)) {
            send(ctx, CommandType::StepOver);
        }
        ImGui::Separator();
        if (ImGui::MenuItem("Stop", "", false, live)) {
            send(ctx, CommandType::Stop);
        }
        ImGui::EndMenu();
    }
    for (const char* m : {"Tracing", "Plugins", "Favourites", "Options"}) {
        if (ImGui::BeginMenu(m)) {
            ImGui::MenuItem("(not implemented)", nullptr, false, false);
            ImGui::EndMenu();
        }
    }
    if (ImGui::BeginMenu("Help")) {
        ImGui::MenuItem("Aracari - a Linux reverse engineering debugger and emulator", nullptr, false, false);
        ImGui::EndMenu();
    }

    // Right-aligned title, like x64dbg's module/thread strip.
    const char* right = ctx.state.emulateMode ? "Aracari (Unicorn / Zydis)"
                                              : "Aracari (ptrace / Zydis)";
    float w = ImGui::CalcTextSize(right).x;
    ImGui::SameLine(ImGui::GetWindowWidth() - w - 16.0f);
    ImGui::TextDisabled("%s", right);

    ImGui::EndMainMenuBar();
}

void drawToolbarRow(GuiContext& ctx) {
    const bool live = ctx.state.launched && !ctx.state.exited;

    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(4, 4));

    ImGui::BeginDisabled(!live);
    if (ImGui::Button(">> Continue")) {
        send(ctx, CommandType::Continue);
    }
    ImGui::SameLine();
    if (ImGui::Button(">| Step Into")) {
        send(ctx, CommandType::StepInto);
    }
    ImGui::SameLine();
    if (ImGui::Button("-> Step Over")) {
        send(ctx, CommandType::StepOver);
    }
    ImGui::SameLine();
    if (ImGui::Button("[] Stop")) {
        send(ctx, CommandType::Stop);
    }
    ImGui::EndDisabled();

    if (ImGui::GetIO().KeyCtrl && ImGui::IsKeyPressed(ImGuiKey_O, false)) {
        if (!s_fileFuture.valid() ||
            s_fileFuture.wait_for(std::chrono::seconds(0)) == std::future_status::ready) {
            s_fileFuture = std::async(std::launch::async, openFileDialog);
        }
    }

    if (live) {
        if (ImGui::IsKeyPressed(ImGuiKey_F5, false)) {
            send(ctx, CommandType::Continue);
        }
        if (ImGui::IsKeyPressed(ImGuiKey_F7, false)) {
            send(ctx, CommandType::StepInto);
        }
        if (ImGui::IsKeyPressed(ImGuiKey_F8, false)) {
            send(ctx, CommandType::StepOver);
        }
    }

    ImGui::SameLine(0.0f, 16.0f);
    ImGui::Checkbox("Follow RIP", &ctx.followRip);

    ImGui::SameLine(0.0f, 16.0f);
    ImGui::TextDisabled("|");
    ImGui::SameLine(0.0f, 16.0f);

    // Tab strip: each button focuses its corresponding docked window.
    struct TabEntry {
        const char* label;      // button text
        const char* windowName; // ImGui window to focus
    };
    static const TabEntry tabs[] = {
        {"CPU", "Disassembly"},
        {"Log", "Log"},
        {"Breakpoints", "Breakpoints"},
        {"Memory Map", "Memory Map"},
        {"Call Stack", "Call Stack"},
        {"Script", "Script Console"},
        {"Symbols", "Functions"},
        {"Threads", "Threads"},
        {"Gadgets", "Gadgets"},
        {"Emulator", "Emulator"},
    };
    for (int i = 0; i < (int)(sizeof(tabs) / sizeof(tabs[0])); ++i) {
        if (i > 0) ImGui::SameLine();
        const bool selected = ctx.activeTab == i;
        if (selected)
            ImGui::PushStyleColor(ImGuiCol_Button, ImGui::GetStyleColorVec4(ImGuiCol_TabActive));
        if (ImGui::Button(tabs[i].label)) {
            ctx.activeTab = i;
            ImGui::SetWindowFocus(tabs[i].windowName);
        }
        if (selected)
            ImGui::PopStyleColor();
    }

    ImGui::PopStyleVar();
    ImGui::Separator();
}

void drawStatusBar(GuiContext& ctx, float height) {
    ImGui::BeginChild("status_bar", ImVec2(0, height), false,
                      ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse);

    const char* word = "No target";
    ImVec4 color = ImVec4(0.6f, 0.6f, 0.6f, 1.0f);
    if (ctx.state.exited) {
        word = "Terminated";
        color = ImVec4(0.9f, 0.4f, 0.4f, 1.0f);
    } else if (ctx.state.running) {
        word = "Running";
        color = ImVec4(0.9f, 0.8f, 0.3f, 1.0f);
    } else if (ctx.state.launched) {
        word = ctx.state.emulateMode ? "Emulating" : "Paused";
        color = ctx.state.emulateMode ? ImVec4(0.6f, 0.95f, 0.6f, 1.0f)
                                      : ImVec4(0.5f, 0.85f, 1.0f, 1.0f);
    }

    ImGui::PushStyleColor(ImGuiCol_Button, color);
    ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(0.05f, 0.05f, 0.05f, 1.0f));
    ImGui::SmallButton(word);
    ImGui::PopStyleColor(2);

    ImGui::SameLine();
    const std::string& msg = ctx.state.log.empty() ? std::string() : ctx.state.log.back();
    ImGui::TextUnformatted(msg.c_str());

    const char* right = "Time Wasted Debugging: 0:00:00";
    float w = ImGui::CalcTextSize(right).x;
    ImGui::SameLine(ImGui::GetWindowWidth() - w - 8.0f);
    ImGui::TextDisabled("%s", right);

    ImGui::EndChild();
}

} // namespace x64dbgr
