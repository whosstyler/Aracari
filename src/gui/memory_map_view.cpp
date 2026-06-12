#include "gui/app.h"

#include <fmt/format.h>

#include "imgui.h"

namespace x64dbgr {

namespace {

const ImVec4 kColAddr = ImVec4(0.45f, 0.62f, 0.85f, 1.0f);
const ImVec4 kColExec = ImVec4(0.55f, 1.00f, 0.55f, 1.0f);
const ImVec4 kColRead = ImVec4(0.85f, 0.85f, 0.88f, 1.0f);
const ImVec4 kColWrite = ImVec4(0.95f, 0.75f, 0.35f, 1.0f);
const ImVec4 kColNone = ImVec4(0.50f, 0.50f, 0.52f, 1.0f);
const ImVec4 kColPath = ImVec4(0.65f, 0.65f, 0.68f, 1.0f);
const ImVec4 kColSize = ImVec4(0.55f, 0.78f, 1.00f, 1.0f);

std::string formatSize(uint64_t bytes) {
    if (bytes >= 1024 * 1024)
        return fmt::format("{:.1f} MB", bytes / (1024.0 * 1024.0));
    if (bytes >= 1024)
        return fmt::format("{:.1f} KB", bytes / 1024.0);
    return fmt::format("{} B", bytes);
}

} // namespace

void drawMemoryMapView(GuiContext& ctx) {
    ImGui::Begin("Memory Map");

    if (!ctx.state.memoryMap || ctx.state.memoryMap->regions().empty()) {
        ImGui::TextDisabled(ctx.state.launched ? "No memory map available."
                                               : "No target launched.");
        ImGui::End();
        return;
    }

    const auto& regions = ctx.state.memoryMap->regions();
    ImGui::TextDisabled("%zu regions", regions.size());

    static char mapFilter[128] = {};
    ImGui::PushItemWidth(-1.0f);
    ImGui::InputTextWithHint("##mapfilter", "filter (e.g. libc, r-xp, stack)",
                             mapFilter, sizeof(mapFilter));
    ImGui::PopItemWidth();

    if (ImGui::BeginTable("memmap", 5,
                          ImGuiTableFlags_BordersInnerV | ImGuiTableFlags_ScrollY |
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Start", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("End", ImGuiTableColumnFlags_WidthFixed, 120.0f);
        ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 80.0f);
        ImGui::TableSetupColumn("Perms", ImGuiTableColumnFlags_WidthFixed, 50.0f);
        ImGui::TableSetupColumn("Path", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();

        std::string filter = mapFilter;
        // Case-insensitive filter.
        std::string filterLower = filter;
        for (char& ch : filterLower) ch = (char)std::tolower((unsigned char)ch);

        ImGuiListClipper clipper;

        // Build filtered list for clipper.
        std::vector<const MemoryRegion*> shown;
        shown.reserve(regions.size());
        for (const auto& r : regions) {
            if (!filter.empty()) {
                std::string haystack = fmt::format("{:x} {:x} {} {}", r.start, r.end,
                                                   r.perms, r.path);
                for (char& ch : haystack) ch = (char)std::tolower((unsigned char)ch);
                if (haystack.find(filterLower) == std::string::npos) continue;
            }
            shown.push_back(&r);
        }

        clipper.Begin((int)shown.size());
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const MemoryRegion& r = *shown[i];
                ImGui::TableNextRow();
                ImGui::PushID(i);

                // Start address
                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable("##row", false,
                                      ImGuiSelectableFlags_SpanAllColumns |
                                          ImGuiSelectableFlags_AllowOverlap)) {
                }
                if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(0)) {
                    ctx.disasmFollow = false;
                    ctx.disasmGotoAddr = r.start;
                }
                if (ImGui::BeginPopupContextItem("mmctx")) {
                    if (ImGui::MenuItem("Goto in disassembly")) {
                        ctx.disasmFollow = false;
                        ctx.disasmGotoAddr = r.start;
                    }
                    ImGui::EndPopup();
                }
                ImGui::SameLine();
                ImGui::TextColored(kColAddr, "%012llx", (unsigned long long)r.start);

                // End address
                ImGui::TableSetColumnIndex(1);
                ImGui::TextColored(kColAddr, "%012llx", (unsigned long long)r.end);

                // Size
                ImGui::TableSetColumnIndex(2);
                ImGui::TextColored(kColSize, "%s", formatSize(r.end - r.start).c_str());

                // Perms
                ImGui::TableSetColumnIndex(3);
                ImVec4 permCol = kColNone;
                if (r.perms.find('x') != std::string::npos)
                    permCol = kColExec;
                else if (r.perms.find('w') != std::string::npos)
                    permCol = kColWrite;
                else if (r.perms.find('r') != std::string::npos)
                    permCol = kColRead;
                ImGui::TextColored(permCol, "%s", r.perms.c_str());

                // Path
                ImGui::TableSetColumnIndex(4);
                ImGui::TextColored(kColPath, "%s", r.path.c_str());

                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    }

    ImGui::End();
}

} // namespace x64dbgr
