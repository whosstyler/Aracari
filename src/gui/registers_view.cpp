#include "gui/app.h"

#include <cstdlib>

#include <fmt/format.h>

#include "core/registers.h"
#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColName = ImVec4(0.62f, 0.62f, 0.65f, 1.0f);
const ImVec4 kColValue = ImVec4(0.86f, 0.86f, 0.88f, 1.0f);
const ImVec4 kColChanged = ImVec4(0.95f, 0.45f, 0.45f, 1.0f);
const ImVec4 kColZero = ImVec4(0.50f, 0.50f, 0.52f, 1.0f);

// Renders one register row. Double-click opens an inline hex editor that sends
// a SetRegister command on Enter.
void reg(GuiContext& ctx, const char* name, uint64_t value, bool changed) {
    ImGui::TextColored(kColName, "%-3s", name);
    ImGui::SameLine(0.0f, 8.0f);

    std::string trimmed = name;
    while (!trimmed.empty() && trimmed.back() == ' ') {
        trimmed.pop_back();
    }
    ImGui::PushID(name);

    std::string popupId = fmt::format("edit_{}", trimmed);
    ImVec4 col = changed ? kColChanged : (value == 0 ? kColZero : kColValue);
    ImGui::TextColored(col, "%016llX", (unsigned long long) value);
    if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0)) {
        std::snprintf(ctx.editBuf, sizeof(ctx.editBuf), "%llx", (unsigned long long) value);
        ImGui::OpenPopup(popupId.c_str());
    }
    if (ImGui::BeginPopup(popupId.c_str())) {
        ImGui::TextDisabled("Set %s (hex):", trimmed.c_str());
        ImGui::SetKeyboardFocusHere();
        if (ImGui::InputText("##val", ctx.editBuf, sizeof(ctx.editBuf),
                             ImGuiInputTextFlags_EnterReturnsTrue |
                                 ImGuiInputTextFlags_CharsHexadecimal)) {
            Command cmd;
            cmd.type = CommandType::SetRegister;
            cmd.text = trimmed;
            cmd.value = std::strtoull(ctx.editBuf, nullptr, 16);
            ctx.commands.push(cmd);
            ctx.editBuf[0] = '\0';
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndPopup();
    }
    ImGui::PopID();
}

} // namespace

void drawRegistersView(GuiContext& ctx) {
    ImGui::Begin("Registers");

    if (!ctx.state.launched) {
        ImGui::TextDisabled("No target launched.");
        ImGui::End();
        return;
    }

    const Registers& r = ctx.state.registers;

    if (!ctx.haveStop) {
        ctx.regsAtStop = r;
        ctx.regsPrevStop = r;
        ctx.stopRipMarker = r.rip;
        ctx.haveStop = true;
    } else if (r.rip != ctx.stopRipMarker) {
        ctx.regsPrevStop = ctx.regsAtStop;
        ctx.regsAtStop = r;
        ctx.stopRipMarker = r.rip;
    }
    const Registers& p = ctx.regsPrevStop;

    ImGui::TextDisabled("(double-click a value to edit)");
    ImGui::Spacing();

    reg(ctx, "RAX", r.rax, r.rax != p.rax);
    reg(ctx, "RBX", r.rbx, r.rbx != p.rbx);
    reg(ctx, "RCX", r.rcx, r.rcx != p.rcx);
    reg(ctx, "RDX", r.rdx, r.rdx != p.rdx);
    reg(ctx, "RBP", r.rbp, r.rbp != p.rbp);
    reg(ctx, "RSP", r.rsp, r.rsp != p.rsp);
    reg(ctx, "RSI", r.rsi, r.rsi != p.rsi);
    reg(ctx, "RDI", r.rdi, r.rdi != p.rdi);
    ImGui::Spacing();
    reg(ctx, "R8 ", r.r8, r.r8 != p.r8);
    reg(ctx, "R9 ", r.r9, r.r9 != p.r9);
    reg(ctx, "R10", r.r10, r.r10 != p.r10);
    reg(ctx, "R11", r.r11, r.r11 != p.r11);
    reg(ctx, "R12", r.r12, r.r12 != p.r12);
    reg(ctx, "R13", r.r13, r.r13 != p.r13);
    reg(ctx, "R14", r.r14, r.r14 != p.r14);
    reg(ctx, "R15", r.r15, r.r15 != p.r15);
    ImGui::Spacing();
    reg(ctx, "RIP", r.rip, r.rip != p.rip);
    ImGui::Spacing();
    reg(ctx, "RFL", r.rflags, r.rflags != p.rflags);

    ImGui::Spacing();
    ImGui::Separator();
    bool firstFlag = true;
    for (const auto& f : rflagsBits()) {
        bool set = (r.rflags >> f.bit) & 1u;
        if (!firstFlag) {
            ImGui::SameLine(0.0f, 8.0f);
        }
        firstFlag = false;
        ImVec4 col = set ? ImVec4(0.85f, 0.85f, 0.88f, 1.0f) : ImVec4(0.45f, 0.45f, 0.47f, 1.0f);
        ImGui::TextColored(col, "%s %d", f.name, set ? 1 : 0);
    }

    ImGui::End();
}

} // namespace x64dbgr
