#include "gui/app.h"

#include <cstdlib>
#include <sstream>
#include <string>

#include "imgui.h"

namespace x64dbgr {

namespace {

uint64_t parseHex(const std::string& s) {
    return static_cast<uint64_t>(std::strtoull(s.c_str(), nullptr, 16));
}

} // namespace

void dispatchCommandLine(GuiContext& ctx, const std::string& line) {
    std::istringstream iss(line);
    std::string verb;
    iss >> verb;
    if (verb.empty()) {
        return;
    }

    Command cmd;
    if (verb == "run" || verb == "r") {
        std::string path;
        iss >> path;
        if (path.empty()) {
            return;
        }
        cmd.type = CommandType::Launch;
        cmd.path = path;
        std::string arg;
        while (iss >> arg) {
            cmd.args.push_back(arg);
        }
        ctx.commands.push(cmd);
    } else if (verb == "c" || verb == "continue" || verb == "g") {
        cmd.type = CommandType::Continue;
        ctx.commands.push(cmd);
    } else if (verb == "si" || verb == "step" || verb == "s") {
        cmd.type = CommandType::StepInto;
        ctx.commands.push(cmd);
    } else if (verb == "so" || verb == "next" || verb == "n") {
        cmd.type = CommandType::StepOver;
        ctx.commands.push(cmd);
    } else if (verb == "bp" || verb == "b") {
        std::string addr;
        iss >> addr;
        if (!addr.empty()) {
            cmd.type = CommandType::ToggleBreakpoint;
            cmd.address = parseHex(addr);
            ctx.commands.push(cmd);
        }
    } else if (verb == "hwbp" || verb == "bph") {
        std::string addr;
        iss >> addr;
        if (!addr.empty()) {
            cmd.type = CommandType::ToggleHardwareBreakpoint;
            cmd.address = parseHex(addr);
            ctx.commands.push(cmd);
        }
    } else if (verb == "bpcond") {
        // bpcond <addr> <condition...>  e.g. bpcond 0x401136 rax==0x5
        std::string addr;
        iss >> addr;
        std::string cond;
        std::getline(iss, cond);
        if (!addr.empty()) {
            cmd.type = CommandType::SetConditionalBreakpoint;
            cmd.address = parseHex(addr);
            size_t firstNonSpace = cond.find_first_not_of(' ');
            cmd.text = firstNonSpace == std::string::npos ? "" : cond.substr(firstNonSpace);
            ctx.commands.push(cmd);
        }
    } else if (verb == "attach" || verb == "at") {
        std::string pidStr;
        iss >> pidStr;
        if (!pidStr.empty()) {
            cmd.type = CommandType::Attach;
            cmd.pid = (pid_t) std::strtol(pidStr.c_str(), nullptr, 10);
            ctx.commands.push(cmd);
        }
    } else if (verb == "set") {
        // set <reg> <hexvalue>
        std::string reg;
        std::string val;
        iss >> reg >> val;
        if (!reg.empty() && !val.empty()) {
            cmd.type = CommandType::SetRegister;
            cmd.text = reg;
            cmd.value = parseHex(val);
            ctx.commands.push(cmd);
        }
    } else if (verb == "write" || verb == "w") {
        // write <addr> <hexbytes...>  e.g. write 0x4011a0 90 90 cc
        std::string addr;
        iss >> addr;
        if (!addr.empty()) {
            cmd.type = CommandType::WriteMemory;
            cmd.address = parseHex(addr);
            std::string byteStr;
            while (iss >> byteStr) {
                cmd.bytes.push_back((uint8_t) std::strtoul(byteStr.c_str(), nullptr, 16));
            }
            if (!cmd.bytes.empty()) {
                ctx.commands.push(cmd);
            }
        }
    } else if (verb == "goto") {
        std::string addr;
        iss >> addr;
        if (!addr.empty()) {
            ctx.disasmFollow = false;
            ctx.disasmGotoAddr = parseHex(addr);
        }
    } else if (verb == "hook") {
        // hook <addr> <lua...>  e.g. hook 0x401136 log(arg(1)) cont()
        std::string addr;
        iss >> addr;
        std::string code;
        std::getline(iss, code);
        if (!addr.empty() && !code.empty()) {
            cmd.type = CommandType::SetHook;
            cmd.address = parseHex(addr);
            size_t firstNonSpace = code.find_first_not_of(' ');
            cmd.text = firstNonSpace == std::string::npos ? "" : code.substr(firstNonSpace);
            ctx.commands.push(cmd);
        }
    } else if (verb == "unhook") {
        std::string addr;
        iss >> addr;
        if (!addr.empty()) {
            cmd.type = CommandType::RemoveHook;
            cmd.address = parseHex(addr);
            ctx.commands.push(cmd);
        }
    } else if (verb == "lua") {
        std::string code;
        std::getline(iss, code);
        size_t firstNonSpace = code.find_first_not_of(' ');
        if (firstNonSpace != std::string::npos) {
            cmd.type = CommandType::RunScript;
            cmd.text = code.substr(firstNonSpace);
            ctx.commands.push(cmd);
        }
    } else if (verb == "emu" || verb == "emulate") {
        std::string first;
        iss >> first;
        if (first.empty()) return;
        if (first == "analyze" || first == "analyse") {
            std::string path;
            iss >> path;
            if (path.empty()) return;
            cmd.type = CommandType::EmuAnalyze;
            cmd.path = path;
            std::string arg;
            while (iss >> arg) cmd.args.push_back(arg);
        } else if (first == "rdtsc" || first == "trace" || first == "syscall" ||
            first == "syscalls" || first == "info" || first == "status") {
            std::string rest;
            std::getline(iss, rest);
            size_t p = rest.find_first_not_of(' ');
            std::string configStr = first;
            if (p != std::string::npos)
                configStr += " " + rest.substr(p);
            cmd.type = CommandType::EmuConfig;
            cmd.text = configStr;
        } else {
            cmd.type = CommandType::EmulateRun;
            cmd.path = first;
            std::string arg;
            while (iss >> arg) cmd.args.push_back(arg);
        }
        ctx.commands.push(cmd);
    } else if (verb == "stop" || verb == "kill") {
        cmd.type = CommandType::Stop;
        ctx.commands.push(cmd);
    }
}

void drawLogView(GuiContext& ctx) {
    ImGui::Begin("Log");

    // Log output region.
    float footer = ImGui::GetFrameHeightWithSpacing() + 4.0f;
    ImGui::BeginChild("log_scroll", ImVec2(0, -footer), true,
                      ImGuiWindowFlags_HorizontalScrollbar);
    for (const auto& line : ctx.state.log) {
        ImVec4 col = ImVec4(0.80f, 0.80f, 0.82f, 1.0f);
        if (line.find("Breakpoint") != std::string::npos) {
            col = ImVec4(0.95f, 0.55f, 0.55f, 1.0f);
        } else if (line.find("Launched") != std::string::npos ||
                   line.find("exited") != std::string::npos) {
            col = ImVec4(0.55f, 0.80f, 1.0f, 1.0f);
        }
        ImGui::TextColored(col, "%s", line.c_str());
    }
    if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 1.0f) {
        ImGui::SetScrollHereY(1.0f);
    }
    ImGui::EndChild();

    // Command input row, like x64dbg's bottom command box.
    ImGui::TextColored(ImVec4(0.62f, 0.62f, 0.65f, 1.0f), "Command:");
    ImGui::SameLine();
    ImGui::PushItemWidth(-1.0f);
    bool submitted = ImGui::InputTextWithHint("##cmd", "run <path> | c | si | so | bp <addr> | stop",
                                              ctx.commandInput, sizeof(ctx.commandInput),
                                              ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::PopItemWidth();

    if (submitted) {
        dispatchCommandLine(ctx, ctx.commandInput);
        ctx.commandInput[0] = '\0';
        ImGui::SetKeyboardFocusHere(-1);
    }

    ImGui::End();
}

} // namespace x64dbgr
