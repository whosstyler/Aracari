#include "gui/app.h"

#include <algorithm>
#include <cstdio>
#include <set>
#include <string>

#include "fmt/format.h"
#include "imgui.h"

namespace x64dbgr {

static void pushEmuCmd(GuiContext& ctx, const char* config) {
    Command c;
    c.type = CommandType::EmuConfig;
    c.text = config;
    ctx.commands.push(c);
}

static const char* syscallName(int nr) {
    switch (nr) {
    case 0:   return "read";
    case 1:   return "write";
    case 2:   return "open";
    case 3:   return "close";
    case 4:   return "stat";
    case 5:   return "fstat";
    case 6:   return "lstat";
    case 7:   return "poll";
    case 8:   return "lseek";
    case 9:   return "mmap";
    case 10:  return "mprotect";
    case 11:  return "munmap";
    case 12:  return "brk";
    case 13:  return "rt_sigaction";
    case 14:  return "rt_sigprocmask";
    case 15:  return "rt_sigreturn";
    case 16:  return "ioctl";
    case 17:  return "pread64";
    case 18:  return "pwrite64";
    case 19:  return "readv";
    case 20:  return "writev";
    case 21:  return "access";
    case 22:  return "pipe";
    case 23:  return "select";
    case 24:  return "sched_yield";
    case 25:  return "mremap";
    case 28:  return "madvise";
    case 32:  return "dup";
    case 33:  return "dup2";
    case 35:  return "nanosleep";
    case 39:  return "getpid";
    case 41:  return "socket";
    case 42:  return "connect";
    case 43:  return "accept";
    case 44:  return "sendto";
    case 45:  return "recvfrom";
    case 46:  return "sendmsg";
    case 47:  return "recvmsg";
    case 48:  return "shutdown";
    case 49:  return "bind";
    case 50:  return "listen";
    case 56:  return "clone";
    case 57:  return "fork";
    case 58:  return "vfork";
    case 59:  return "execve";
    case 60:  return "exit";
    case 61:  return "wait4";
    case 62:  return "kill";
    case 63:  return "uname";
    case 72:  return "fcntl";
    case 78:  return "getdents";
    case 79:  return "getcwd";
    case 80:  return "chdir";
    case 82:  return "rename";
    case 83:  return "mkdir";
    case 85:  return "creat";
    case 87:  return "unlink";
    case 89:  return "readlink";
    case 96:  return "gettimeofday";
    case 97:  return "getrlimit";
    case 99:  return "sysinfo";
    case 101: return "ptrace";
    case 102: return "getuid";
    case 104: return "getgid";
    case 107: return "geteuid";
    case 108: return "getegid";
    case 110: return "getppid";
    case 131: return "sigaltstack";
    case 158: return "arch_prctl";
    case 186: return "gettid";
    case 202: return "futex";
    case 217: return "getdents64";
    case 218: return "set_tid_address";
    case 228: return "clock_gettime";
    case 230: return "clock_nanosleep";
    case 231: return "exit_group";
    case 257: return "openat";
    case 262: return "newfstatat";
    case 273: return "set_robust_list";
    case 302: return "prlimit64";
    case 318: return "getrandom";
    case 334: return "rseq";
    default:  return nullptr;
    }
}

static std::string formatSyscallEntry(const std::string& raw) {
    // Raw format: "syscall NNN (0xA, 0xB, 0xC) = RET"
    //         or: "syscall NNN (0xA) => exit"
    // Extract the number after "syscall".
    int nr = -1;
    if (raw.size() > 8 && raw.compare(0, 7, "syscall") == 0) {
        size_t i = 7;
        while (i < raw.size() && raw[i] == ' ') ++i;
        nr = 0;
        while (i < raw.size() && raw[i] >= '0' && raw[i] <= '9')
            nr = nr * 10 + (raw[i++] - '0');
    }
    const char* name = nr >= 0 ? syscallName(nr) : nullptr;
    if (!name) return raw;

    // Find the part after the number (the args portion).
    size_t paren = raw.find('(');
    if (paren == std::string::npos) return raw;
    return fmt::format("{:<20s} {}", name, raw.substr(paren));
}

static std::set<int> s_traceSelection;
static std::set<int> s_syscallSelection;
static int s_traceLastClicked = -1;
static int s_syscallLastClicked = -1;

static void copySelection(const std::vector<std::string>& entries,
                           const std::set<int>& selection,
                           bool resolveSyscalls) {
    std::string buf;
    for (int idx : selection) {
        if (idx < 0 || idx >= (int)entries.size()) continue;
        if (!buf.empty()) buf += '\n';
        if (resolveSyscalls)
            buf += formatSyscallEntry(entries[idx]);
        else
            buf += entries[idx];
    }
    if (!buf.empty())
        ImGui::SetClipboardText(buf.c_str());
}

static void copyAll(const std::vector<std::string>& entries, bool resolveSyscalls) {
    std::string buf;
    for (const auto& e : entries) {
        if (!buf.empty()) buf += '\n';
        buf += resolveSyscalls ? formatSyscallEntry(e) : e;
    }
    if (!buf.empty())
        ImGui::SetClipboardText(buf.c_str());
}

static void handleSelection(std::set<int>& sel, int& lastClicked, int idx) {
    bool shift = ImGui::GetIO().KeyShift;
    bool ctrl = ImGui::GetIO().KeyCtrl;

    if (shift && lastClicked >= 0) {
        int lo = std::min(lastClicked, idx);
        int hi = std::max(lastClicked, idx);
        if (!ctrl) sel.clear();
        for (int i = lo; i <= hi; ++i) sel.insert(i);
    } else if (ctrl) {
        if (sel.count(idx)) sel.erase(idx);
        else sel.insert(idx);
    } else {
        sel.clear();
        sel.insert(idx);
    }
    lastClicked = idx;
}

static void drawAnalysisTab(const DebuggeeState::EmuStatus& es) {
    ImGui::TextColored(
        es.analysisExitCode == 0
            ? ImVec4(0.6f, 0.95f, 0.6f, 1.0f)
            : ImVec4(0.95f, 0.55f, 0.55f, 1.0f),
        "Exited with code %d", es.analysisExitCode);
    ImGui::Separator();

    ImGui::BeginChild("##analysis_scroll", ImVec2(0, 0), true,
                      ImGuiWindowFlags_HorizontalScrollbar);
    for (const auto& line : es.analysisReport) {
        if (line.empty()) {
            ImGui::Spacing();
        } else if (line[0] == '[') {
            ImGui::Spacing();
            ImGui::TextColored(ImVec4(0.55f, 0.80f, 1.0f, 1.0f),
                               "%s", line.c_str());
        } else if (line.find("WARNING") != std::string::npos) {
            ImGui::TextColored(ImVec4(0.95f, 0.55f, 0.35f, 1.0f),
                               "%s", line.c_str());
        } else if (line.find("ptrace") != std::string::npos ||
                   line.find("TracerPid") != std::string::npos) {
            ImGui::TextColored(ImVec4(0.95f, 0.45f, 0.45f, 1.0f),
                               "%s", line.c_str());
        } else if (line.find("stdin") != std::string::npos) {
            ImGui::TextColored(ImVec4(0.95f, 0.75f, 0.35f, 1.0f),
                               "%s", line.c_str());
        } else {
            ImGui::TextColored(ImVec4(0.80f, 0.80f, 0.82f, 1.0f),
                               "%s", line.c_str());
        }
    }
    ImGui::EndChild();
}

static void drawTraceTab(GuiContext& ctx, const DebuggeeState::EmuStatus& es) {
    if (es.traceLog.empty()) {
        ImGui::TextColored(ImVec4(0.5f, 0.5f, 0.5f, 1.0f),
            es.traceEnabled ? "Tracing active — step or continue to collect data."
                            : "Enable 'Trace Instructions' then step/continue.");
        return;
    }

    ImGui::Text("%zu entries", es.traceLog.size());
    ImGui::SameLine();
    if (ImGui::SmallButton("Clear##trace"))
        pushEmuCmd(ctx, "trace clear");
    ImGui::SameLine();
    if (ImGui::SmallButton("Copy All##trace"))
        copyAll(es.traceLog, false);

    if (ImGui::BeginTable("##trace_table", 3,
            ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg |
            ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable |
            ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 50.0f);
        ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 140.0f);
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper;
        clipper.Begin((int)es.traceLog.size());
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                ImGui::TableNextRow();
                bool selected = s_traceSelection.count(i) > 0;

                ImGui::TableSetColumnIndex(0);
                char label[32];
                snprintf(label, sizeof(label), "%d##t%d", i, i);
                if (ImGui::Selectable(label, selected,
                        ImGuiSelectableFlags_SpanAllColumns |
                        ImGuiSelectableFlags_AllowOverlap)) {
                    handleSelection(s_traceSelection, s_traceLastClicked, i);
                }

                char ctxId[32];
                snprintf(ctxId, sizeof(ctxId), "tctx%d", i);
                if (ImGui::BeginPopupContextItem(ctxId)) {
                    if (ImGui::MenuItem("Copy Row")) {
                        ImGui::SetClipboardText(es.traceLog[i].c_str());
                    }
                    if (!s_traceSelection.empty() && ImGui::MenuItem("Copy Selected")) {
                        copySelection(es.traceLog, s_traceSelection, false);
                    }
                    if (ImGui::MenuItem("Copy All")) {
                        copyAll(es.traceLog, false);
                    }
                    ImGui::EndPopup();
                }

                // Parse "0xADDR: AA BB CC" from the trace entry.
                const auto& entry = es.traceLog[i];
                size_t colon = entry.find(':');
                std::string addr = colon != std::string::npos ? entry.substr(0, colon) : entry;
                std::string bytes = colon != std::string::npos ? entry.substr(colon + 2) : "";

                ImGui::TableSetColumnIndex(1);
                ImGui::TextColored(ImVec4(0.55f, 0.80f, 1.0f, 1.0f), "%s", addr.c_str());
                ImGui::TableSetColumnIndex(2);
                ImGui::TextColored(ImVec4(0.75f, 0.85f, 0.95f, 1.0f), "%s", bytes.c_str());
            }
        }
        clipper.End();

        if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 1.0f)
            ImGui::SetScrollHereY(1.0f);

        ImGui::EndTable();
    }
}

static ImVec4 syscallColor(const char* name) {
    if (!name) return ImVec4(0.80f, 0.80f, 0.82f, 1.0f);
    // I/O
    if (strcmp(name, "write") == 0 || strcmp(name, "writev") == 0 ||
        strcmp(name, "read") == 0 || strcmp(name, "readv") == 0)
        return ImVec4(0.55f, 0.95f, 0.75f, 1.0f);
    // File ops
    if (strcmp(name, "open") == 0 || strcmp(name, "openat") == 0 ||
        strcmp(name, "close") == 0 || strcmp(name, "access") == 0 ||
        strcmp(name, "newfstatat") == 0 || strcmp(name, "fstat") == 0 ||
        strcmp(name, "stat") == 0 || strcmp(name, "readlink") == 0)
        return ImVec4(0.55f, 0.80f, 1.0f, 1.0f);
    // Memory
    if (strcmp(name, "mmap") == 0 || strcmp(name, "mprotect") == 0 ||
        strcmp(name, "munmap") == 0 || strcmp(name, "brk") == 0)
        return ImVec4(0.85f, 0.75f, 0.95f, 1.0f);
    // Exit
    if (strcmp(name, "exit") == 0 || strcmp(name, "exit_group") == 0)
        return ImVec4(0.95f, 0.55f, 0.55f, 1.0f);
    // Anti-debug
    if (strcmp(name, "ptrace") == 0)
        return ImVec4(0.95f, 0.45f, 0.45f, 1.0f);
    // Process
    if (strcmp(name, "clone") == 0 || strcmp(name, "fork") == 0 ||
        strcmp(name, "execve") == 0)
        return ImVec4(0.95f, 0.75f, 0.35f, 1.0f);
    return ImVec4(0.80f, 0.80f, 0.82f, 1.0f);
}

struct ParsedSyscall {
    int nr;
    const char* name;
    std::string args;
    std::string ret;
    std::string detail;
};

static ParsedSyscall parseSyscallEntry(const std::string& raw) {
    ParsedSyscall p;
    p.nr = -1;
    p.name = nullptr;

    // "syscall NNN (args) = RET" or "syscall NNN (args) = RET | detail"
    // or "syscall NNN (0xA) => exit"
    if (raw.size() < 10 || raw.compare(0, 7, "syscall") != 0)
        return p;

    // Extract detail after " | " first (before it interferes with other parsing).
    std::string body = raw;
    size_t pipe = raw.find(" | ");
    if (pipe != std::string::npos) {
        p.detail = raw.substr(pipe + 3);
        body = raw.substr(0, pipe);
    }

    size_t i = 7;
    while (i < body.size() && body[i] == ' ') ++i;
    p.nr = 0;
    while (i < body.size() && body[i] >= '0' && body[i] <= '9')
        p.nr = p.nr * 10 + (body[i++] - '0');

    p.name = syscallName(p.nr);

    size_t popen = body.find('(');
    size_t pclose = body.rfind(')');
    if (popen != std::string::npos && pclose != std::string::npos && pclose > popen)
        p.args = body.substr(popen + 1, pclose - popen - 1);

    size_t eq = body.find("= ", pclose != std::string::npos ? pclose : 0);
    size_t arrow = body.find("=> ", pclose != std::string::npos ? pclose : 0);
    if (arrow != std::string::npos)
        p.ret = body.substr(arrow + 3);
    else if (eq != std::string::npos)
        p.ret = body.substr(eq + 2);

    return p;
}

static void drawSyscallTab(GuiContext& ctx, const DebuggeeState::EmuStatus& es) {
    if (es.syscallLog.empty()) {
        ImGui::TextColored(ImVec4(0.5f, 0.5f, 0.5f, 1.0f),
            es.syscallTraceEnabled ? "Tracing active — continue to collect data."
                                   : "Enable 'Trace Syscalls' then continue.");
        return;
    }

    ImGui::Text("%zu calls", es.syscallLog.size());
    ImGui::SameLine();
    if (ImGui::SmallButton("Clear##syscall"))
        pushEmuCmd(ctx, "syscall clear");
    ImGui::SameLine();
    if (ImGui::SmallButton("Copy All##syscall"))
        copyAll(es.syscallLog, true);

    if (ImGui::BeginTable("##syscall_table", 5,
            ImGuiTableFlags_ScrollY | ImGuiTableFlags_RowBg |
            ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_Resizable |
            ImGuiTableFlags_SizingStretchProp)) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 40.0f);
        ImGui::TableSetupColumn("Syscall", ImGuiTableColumnFlags_WidthFixed, 140.0f);
        ImGui::TableSetupColumn("Arguments", ImGuiTableColumnFlags_WidthFixed, 200.0f);
        ImGui::TableSetupColumn("Return", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupColumn("Data", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper;
        clipper.Begin((int)es.syscallLog.size());
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                ImGui::TableNextRow();
                bool selected = s_syscallSelection.count(i) > 0;
                auto p = parseSyscallEntry(es.syscallLog[i]);
                ImVec4 col = syscallColor(p.name);

                ImGui::TableSetColumnIndex(0);
                char label[32];
                snprintf(label, sizeof(label), "%d##s%d", i, i);
                if (ImGui::Selectable(label, selected,
                        ImGuiSelectableFlags_SpanAllColumns |
                        ImGuiSelectableFlags_AllowOverlap)) {
                    handleSelection(s_syscallSelection, s_syscallLastClicked, i);
                }

                char ctxId[32];
                snprintf(ctxId, sizeof(ctxId), "sctx%d", i);
                if (ImGui::BeginPopupContextItem(ctxId)) {
                    std::string formatted = formatSyscallEntry(es.syscallLog[i]);
                    if (ImGui::MenuItem("Copy Row")) {
                        ImGui::SetClipboardText(formatted.c_str());
                    }
                    if (!s_syscallSelection.empty() && ImGui::MenuItem("Copy Selected")) {
                        copySelection(es.syscallLog, s_syscallSelection, true);
                    }
                    if (ImGui::MenuItem("Copy All")) {
                        copyAll(es.syscallLog, true);
                    }
                    ImGui::EndPopup();
                }

                ImGui::TableSetColumnIndex(1);
                if (p.name)
                    ImGui::TextColored(col, "%s (%d)", p.name, p.nr);
                else
                    ImGui::TextColored(col, "nr %d", p.nr);

                ImGui::TableSetColumnIndex(2);
                ImGui::TextColored(ImVec4(0.70f, 0.70f, 0.72f, 1.0f), "%s", p.args.c_str());

                ImGui::TableSetColumnIndex(3);
                ImVec4 retCol = ImVec4(0.80f, 0.80f, 0.82f, 1.0f);
                if (!p.ret.empty() && p.ret[0] == '-')
                    retCol = ImVec4(0.95f, 0.45f, 0.45f, 1.0f);
                else if (p.ret == "exit")
                    retCol = ImVec4(0.95f, 0.55f, 0.55f, 1.0f);
                ImGui::TextColored(retCol, "%s", p.ret.c_str());

                ImGui::TableSetColumnIndex(4);
                if (!p.detail.empty()) {
                    ImVec4 detailCol = ImVec4(0.60f, 0.85f, 0.95f, 1.0f);
                    ImGui::TextColored(detailCol, "%s", p.detail.c_str());
                }
            }
        }
        clipper.End();

        if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 1.0f)
            ImGui::SetScrollHereY(1.0f);

        ImGui::EndTable();
    }
}

static void drawConsoleTab(GuiContext& ctx, const DebuggeeState::EmuStatus& es) {
    static const ImVec4 kStdoutColor = ImVec4(0.85f, 0.90f, 0.85f, 1.0f);
    static const ImVec4 kStderrColor = ImVec4(0.95f, 0.55f, 0.55f, 1.0f);

    float inputHeight = ImGui::GetFrameHeightWithSpacing() + 4.0f;
    ImVec2 avail = ImGui::GetContentRegionAvail();

    ImGui::BeginChild("##console_output", ImVec2(0, avail.y - inputHeight), true,
                      ImGuiWindowFlags_HorizontalScrollbar);

    if (es.consoleOutput.empty()) {
        ImGui::TextColored(ImVec4(0.5f, 0.5f, 0.5f, 1.0f),
            "No output yet. Continue execution to see stdout/stderr.");
    } else {
        for (const auto& line : es.consoleOutput) {
            ImVec4 col = line.isStderr ? kStderrColor : kStdoutColor;
            if (line.isStderr) {
                ImGui::TextColored(ImVec4(0.6f, 0.3f, 0.3f, 1.0f), "[stderr]");
                ImGui::SameLine();
            }
            ImGui::TextColored(col, "%s", line.text.c_str());
        }
        if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 1.0f)
            ImGui::SetScrollHereY(1.0f);
    }

    ImGui::EndChild();

    // Stdin input line.
    if (es.waitingForInput) {
        ImGui::TextColored(ImVec4(0.95f, 0.75f, 0.35f, 1.0f), ">>>");
    } else {
        ImGui::TextColored(ImVec4(0.5f, 0.5f, 0.5f, 1.0f), ">>>");
    }
    ImGui::SameLine();

    ImGui::PushItemWidth(-1);
    bool submitted = ImGui::InputText("##emu_stdin", ctx.emuStdinInput,
                                       sizeof(ctx.emuStdinInput),
                                       ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::PopItemWidth();

    if (es.waitingForInput && !ImGui::IsAnyItemActive()) {
        ImGui::SetKeyboardFocusHere(-1);
    }

    if (submitted && ctx.emuStdinInput[0] != '\0') {
        Command cmd;
        cmd.type = CommandType::EmuStdin;
        cmd.text = ctx.emuStdinInput;
        ctx.commands.push(cmd);
        ctx.emuStdinInput[0] = '\0';
    }
}

void drawEmulatorView(GuiContext& ctx) {
    ImGui::Begin("Emulator");

    const auto& es = ctx.state.emuStatus;

    if (es.analysisRunning) {
        ImGui::TextColored(ImVec4(0.95f, 0.75f, 0.35f, 1.0f),
                           "Running analysis...");
        ImGui::End();
        return;
    }

    bool hasAnalysis = es.analysisComplete && !es.analysisReport.empty();
    bool isLive = ctx.state.emulateMode;

    if (!hasAnalysis && !isLive) {
        ImGui::TextColored(ImVec4(0.5f, 0.5f, 0.5f, 1.0f),
                           "Not in emulation mode. Use 'emu <path>' or File > Open.");
        ImGui::End();
        return;
    }

    if (isLive) {
        ImGui::TextColored(ImVec4(0.6f, 0.95f, 0.6f, 1.0f), "Emulation Active");
        ImGui::SameLine();
        ImGui::TextColored(ImVec4(0.55f, 0.55f, 0.58f, 1.0f),
                           "  |  %lu instructions", (unsigned long)es.insnCount);
        ImGui::Separator();

        {
            bool rdtsc = es.rdtscSpoof;
            if (ImGui::Checkbox("RDTSC Spoof", &rdtsc))
                pushEmuCmd(ctx, rdtsc ? "rdtsc on" : "rdtsc off");
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Fake RDTSC returns small deltas — defeats timing checks");

            ImGui::SameLine(0, 20);
            bool trace = es.traceEnabled;
            if (ImGui::Checkbox("Trace Instructions", &trace))
                pushEmuCmd(ctx, trace ? "trace on" : "trace off");
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Log every instruction address + bytes (up to 10k)");

            ImGui::SameLine(0, 20);
            bool syscall = es.syscallTraceEnabled;
            if (ImGui::Checkbox("Trace Syscalls", &syscall))
                pushEmuCmd(ctx, syscall ? "syscall on" : "syscall off");
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Log every syscall number, args, and return value");
        }

        ImGui::Separator();
    }

    if (ImGui::BeginTabBar("##emu_tabs")) {
        if (hasAnalysis) {
            if (ImGui::BeginTabItem("Analysis Report")) {
                drawAnalysisTab(es);
                ImGui::EndTabItem();
            }
        }
        if (isLive) {
            static bool s_lastWaiting = false;
            ImGuiTabItemFlags consoleFlags = 0;
            if (es.waitingForInput && !s_lastWaiting)
                consoleFlags = ImGuiTabItemFlags_SetSelected;
            s_lastWaiting = es.waitingForInput;
            if (ImGui::BeginTabItem("Console", nullptr, consoleFlags)) {
                drawConsoleTab(ctx, es);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("Instruction Trace")) {
                drawTraceTab(ctx, es);
                ImGui::EndTabItem();
            }
            if (ImGui::BeginTabItem("Syscall Log")) {
                drawSyscallTab(ctx, es);
                ImGui::EndTabItem();
            }
        }
        ImGui::EndTabBar();
    }

    ImGui::End();
}

} // namespace x64dbgr
