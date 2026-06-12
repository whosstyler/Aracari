#include "gui/app.h"

#include <cstdio>
#include <cstring>

#include "imgui.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include "imgui_internal.h"

#include <GLFW/glfw3.h>

#include "disasm/disassembler.h"

namespace x64dbgr {

namespace {

void glfwErrorCallback(int error, const char* description) {
    std::fprintf(stderr, "GLFW error %d: %s\n", error, description);
}

} // namespace

void applyX64dbgTheme() {
    ImGuiStyle& style = ImGui::GetStyle();
    style.WindowRounding = 0.0f;
    style.ChildRounding = 0.0f;
    style.FrameRounding = 0.0f;
    style.PopupRounding = 0.0f;
    style.ScrollbarRounding = 0.0f;
    style.GrabRounding = 0.0f;
    style.TabRounding = 0.0f;
    style.WindowBorderSize = 1.0f;
    style.FrameBorderSize = 0.0f;
    style.WindowPadding = ImVec2(4, 4);
    style.FramePadding = ImVec2(5, 3);
    style.ItemSpacing = ImVec2(5, 3);
    style.ItemInnerSpacing = ImVec2(4, 3);
    style.CellPadding = ImVec2(4, 1);
    style.ScrollbarSize = 14.0f;
    style.TabBarBorderSize = 1.0f;

    ImVec4* c = style.Colors;
    const ImVec4 bg = ImVec4(0.16f, 0.16f, 0.17f, 1.00f);
    const ImVec4 bgDark = ImVec4(0.11f, 0.11f, 0.12f, 1.00f);
    const ImVec4 blue = ImVec4(0.13f, 0.33f, 0.55f, 1.00f);
    const ImVec4 blueHi = ImVec4(0.18f, 0.43f, 0.70f, 1.00f);

    c[ImGuiCol_Text] = ImVec4(0.88f, 0.88f, 0.88f, 1.00f);
    c[ImGuiCol_TextDisabled] = ImVec4(0.50f, 0.50f, 0.52f, 1.00f);
    c[ImGuiCol_WindowBg] = bg;
    c[ImGuiCol_ChildBg] = ImVec4(0.14f, 0.14f, 0.15f, 1.00f);
    c[ImGuiCol_PopupBg] = ImVec4(0.13f, 0.13f, 0.14f, 1.00f);
    c[ImGuiCol_Border] = ImVec4(0.04f, 0.04f, 0.04f, 1.00f);
    c[ImGuiCol_FrameBg] = bgDark;
    c[ImGuiCol_FrameBgHovered] = ImVec4(0.20f, 0.20f, 0.22f, 1.00f);
    c[ImGuiCol_FrameBgActive] = ImVec4(0.24f, 0.24f, 0.26f, 1.00f);
    c[ImGuiCol_TitleBg] = bgDark;
    c[ImGuiCol_TitleBgActive] = blue;
    c[ImGuiCol_TitleBgCollapsed] = bgDark;
    c[ImGuiCol_MenuBarBg] = ImVec4(0.18f, 0.18f, 0.19f, 1.00f);
    c[ImGuiCol_ScrollbarBg] = bgDark;
    c[ImGuiCol_ScrollbarGrab] = ImVec4(0.32f, 0.32f, 0.34f, 1.00f);
    c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.40f, 0.40f, 0.42f, 1.00f);
    c[ImGuiCol_ScrollbarGrabActive] = ImVec4(0.48f, 0.48f, 0.50f, 1.00f);
    c[ImGuiCol_CheckMark] = ImVec4(0.50f, 0.78f, 1.00f, 1.00f);
    c[ImGuiCol_SliderGrab] = blueHi;
    c[ImGuiCol_SliderGrabActive] = blueHi;
    c[ImGuiCol_Button] = ImVec4(0.24f, 0.24f, 0.26f, 1.00f);
    c[ImGuiCol_ButtonHovered] = blueHi;
    c[ImGuiCol_ButtonActive] = blue;
    c[ImGuiCol_Header] = blue;
    c[ImGuiCol_HeaderHovered] = blueHi;
    c[ImGuiCol_HeaderActive] = blueHi;
    c[ImGuiCol_Separator] = ImVec4(0.04f, 0.04f, 0.04f, 1.00f);
    c[ImGuiCol_Tab] = ImVec4(0.16f, 0.16f, 0.17f, 1.00f);
    c[ImGuiCol_TabHovered] = blueHi;
    c[ImGuiCol_TabActive] = blue;
    c[ImGuiCol_TabUnfocused] = ImVec4(0.14f, 0.14f, 0.15f, 1.00f);
    c[ImGuiCol_TabUnfocusedActive] = ImVec4(0.18f, 0.26f, 0.36f, 1.00f);
    c[ImGuiCol_TableHeaderBg] = ImVec4(0.20f, 0.20f, 0.22f, 1.00f);
    c[ImGuiCol_TableBorderStrong] = ImVec4(0.04f, 0.04f, 0.04f, 1.00f);
    c[ImGuiCol_TableBorderLight] = ImVec4(0.08f, 0.08f, 0.09f, 1.00f);
    c[ImGuiCol_TableRowBg] = ImVec4(0.15f, 0.15f, 0.16f, 1.00f);
    c[ImGuiCol_TableRowBgAlt] = ImVec4(0.17f, 0.17f, 0.18f, 1.00f);
    c[ImGuiCol_DockingPreview] = blueHi;
    c[ImGuiCol_DockingEmptyBg] = bgDark;
}

App::App(CommandQueue& commands, StateStore& store, const std::string& initialTarget)
    : m_commands(commands), m_store(store), m_initialTarget(initialTarget) {}

App::~App() {
    if (m_window) {
        ImGui_ImplOpenGL3_Shutdown();
        ImGui_ImplGlfw_Shutdown();
        ImGui::DestroyContext();
        glfwDestroyWindow(m_window);
        glfwTerminate();
    }
    delete m_ctx;
}

bool App::init() {
    glfwSetErrorCallback(glfwErrorCallback);
    if (!glfwInit()) {
        std::fprintf(stderr, "Failed to initialize GLFW\n");
        return false;
    }

    const char* glslVersion = "#version 130";
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);

    m_window = glfwCreateWindow(1280, 800, "Aracari", nullptr, nullptr);
    if (!m_window) {
        std::fprintf(stderr, "Failed to create GLFW window\n");
        glfwTerminate();
        return false;
    }
    glfwMakeContextCurrent(m_window);
    glfwSwapInterval(1);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_DockingEnable;
    io.IniFilename = nullptr; // we build our own default layout

    applyX64dbgTheme();
    ImGui_ImplGlfw_InitForOpenGL(m_window, true);
    ImGui_ImplOpenGL3_Init(glslVersion);

    static Disassembler disasm;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
    m_ctx = new GuiContext{.commands = m_commands, .state = {}, .disasm = disasm};
#pragma GCC diagnostic pop
    return true;
}

void App::buildDefaultLayout(ImGuiID dockspaceId) {
    ImGui::DockBuilderRemoveNode(dockspaceId);
    ImGui::DockBuilderAddNode(dockspaceId, ImGuiDockNodeFlags_DockSpace);
    ImGui::DockBuilderSetNodeSize(dockspaceId, ImGui::GetMainViewport()->WorkSize);

    // Split into a top half (disasm + registers) and a bottom half (dump + stack).
    ImGuiID topId = 0;
    ImGuiID bottomId = 0;
    ImGui::DockBuilderSplitNode(dockspaceId, ImGuiDir_Up, 0.62f, &topId, &bottomId);

    ImGuiID disasmId = 0;
    ImGuiID regsId = 0;
    ImGui::DockBuilderSplitNode(topId, ImGuiDir_Left, 0.72f, &disasmId, &regsId);

    ImGuiID dumpId = 0;
    ImGuiID stackId = 0;
    ImGui::DockBuilderSplitNode(bottomId, ImGuiDir_Left, 0.62f, &dumpId, &stackId);

    ImGui::DockBuilderDockWindow("Disassembly", disasmId);
    ImGui::DockBuilderDockWindow("Functions", disasmId);
    ImGui::DockBuilderDockWindow("Breakpoints", disasmId);
    ImGui::DockBuilderDockWindow("Memory Map", disasmId);
    ImGui::DockBuilderDockWindow("Threads", disasmId);
    ImGui::DockBuilderDockWindow("Gadgets", disasmId);
    ImGui::DockBuilderDockWindow("Registers", regsId);
    ImGui::DockBuilderDockWindow("Dump", dumpId);
    ImGui::DockBuilderDockWindow("Log", dumpId);
    ImGui::DockBuilderDockWindow("Script Console", dumpId);
    ImGui::DockBuilderDockWindow("Emulator", dumpId);
    ImGui::DockBuilderDockWindow("Stack", stackId);
    ImGui::DockBuilderDockWindow("Call Stack", stackId);
    ImGui::DockBuilderFinish(dockspaceId);
}

void App::run() {
    while (!glfwWindowShouldClose(m_window) && !m_ctx->requestQuit) {
        glfwPollEvents();

        if (!m_launchedInitial && !m_initialTarget.empty()) {
            dispatchCommandLine(*m_ctx, "run " + m_initialTarget);
            m_launchedInitial = true;
        }

        m_ctx->state = m_store.snapshot();

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        drawFrame();

        ImGui::Render();
        int w = 0;
        int h = 0;
        glfwGetFramebufferSize(m_window, &w, &h);
        glViewport(0, 0, w, h);
        glClearColor(0.09f, 0.09f, 0.10f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        glfwSwapBuffers(m_window);
    }

    Command quit;
    quit.type = CommandType::Quit;
    m_commands.push(quit);
}

void App::drawFrame() {
    drawMenuBar(*m_ctx);

    ImGuiViewport* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);
    ImGui::SetNextWindowViewport(viewport->ID);

    ImGuiWindowFlags hostFlags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse |
                                 ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                                 ImGuiWindowFlags_NoBringToFrontOnFocus |
                                 ImGuiWindowFlags_NoNavFocus | ImGuiWindowFlags_NoDocking;

    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0.0f, 0.0f));
    ImGui::Begin("x64dbgr_host", nullptr, hostFlags);
    ImGui::PopStyleVar(3);

    drawToolbarRow(*m_ctx);

    const float statusHeight = ImGui::GetFrameHeight() + 4.0f;
    ImGuiID dockspaceId = ImGui::GetID("x64dbgr_dockspace");
    if (!m_layoutBuilt) {
        buildDefaultLayout(dockspaceId);
        m_layoutBuilt = true;
    }
    ImVec2 dockSize = ImVec2(0.0f, -statusHeight);
    ImGui::DockSpace(dockspaceId, dockSize, ImGuiDockNodeFlags_None);

    drawStatusBar(*m_ctx, statusHeight);

    ImGui::End();

    drawDisassemblyView(*m_ctx);
    drawFunctionsView(*m_ctx);
    drawRegistersView(*m_ctx);
    drawStackView(*m_ctx);
    drawDumpView(*m_ctx);
    drawCallStackView(*m_ctx);
    drawBreakpointsView(*m_ctx);
    drawMemoryMapView(*m_ctx);
    drawThreadsView(*m_ctx);
    drawGadgetsView(*m_ctx);
    drawEmulatorView(*m_ctx);
    drawLogView(*m_ctx);
    drawScriptConsoleView(*m_ctx);
    drawHookEditor(*m_ctx);
    drawLaunchDialog(*m_ctx);
    drawFuncDisasmWindows(*m_ctx);
}

} // namespace x64dbgr
