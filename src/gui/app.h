#pragma once

#include <set>
#include <string>
#include <vector>

#include "core/gadget_scanner.h"
#include "core/memory.h"
#include "disasm/disassembler.h"
#include "ipc/command_queue.h"

struct GLFWwindow;

namespace x64dbgr {

// Shared GUI state passed to each pane each frame.
struct GuiContext {
    CommandQueue& commands;
    DebuggeeState state;         // snapshot for this frame
    Disassembler& disasm;        // for decoding the memory window
    char commandInput[256] = {}; // command bar text buffer
    bool followRip = true;       // auto-scroll disassembly to RIP
    bool scrollToRip = false;    // request to recenter this frame
    uint64_t prevRip = 0;        // detect RIP changes to trigger autoscroll
    int activeTab = 0;           // selected top-level tab (0 == CPU)
    bool requestQuit = false;    // set by File > Exit

    // Register-change tracking so the registers pane can highlight deltas (like
    // x64dbg's red values). Updated when execution advances to a new stop.
    Registers regsAtStop{};
    Registers regsPrevStop{};
    uint64_t stopRipMarker = 0;
    bool haveStop = false;

    // Disassembly view navigation: follow RIP vs. an explicit goto base. The
    // GUI requests the engine's disasm window via SetDisasmView when these
    // change (tracked against sent* to avoid spamming the queue).
    bool disasmFollow = true;
    uint64_t disasmGotoAddr = 0;
    char gotoBuf[32] = {};
    uint64_t sentDisasmBase = UINT64_MAX;
    uint64_t sentDisasmLen = UINT64_MAX;

    // Disassembly multi-select: click selects one, Shift extends range, Ctrl toggles.
    std::set<int> disasmSelection;  // indices into current instruction list
    int disasmLastClicked = -1;     // anchor for shift-select

    // Inline edit popups for registers / memory.
    char editBuf[64] = {};

    // Stack-write popup (spoof return / write [RSP+N]).
    bool stackWriteOpen = false;
    bool stackWriteFocus = false;
    uint64_t stackWriteOffset = 0;   // byte offset from RSP
    char stackWriteBuf[32] = {};     // hex value input
    char stackWriteLabel[64] = {};   // popup title

    // Functions pane filter.
    char funcFilter[128] = {};

    // Hook editor modal. Opened from the Functions pane / disassembly. Holds the
    // target address and a Lua source buffer; Apply sends a SetHook command.
    bool hookEditorOpen = false;
    bool hookEditorFocus = false;     // request focus + open on next frame
    uint64_t hookEditorAddr = 0;
    char hookEditorName[96] = {};     // symbol label for the title
    char hookEditorBuf[4096] = {};

    // Script console (REPL) input buffer.
    char consoleInput[1024] = {};

    // Function disassembly popup windows.
    struct FuncDisasmWindow {
        uint64_t address = 0;
        std::string title;       // "name [module]"
        std::string name;
        std::string module;
        std::vector<Instruction> insns;
        bool open = true;
        bool loaded = false;
    };
    std::vector<FuncDisasmWindow> funcWindows;

    // Cached gadget scan results (populated on demand from the Gadgets view).
    std::vector<Gadget> gadgets;

    // Emulator console stdin input.
    char emuStdinInput[512] = {};

    // Launch dialog state (File > Open flow).
    bool launchDialogOpen = false;
    bool launchDialogFocus = false;
    char launchPath[512] = {};
    char launchArgs[512] = {};
    bool launchUseEmulator = false;
    bool launchRdtscSpoof = true;
    bool launchTrace = false;
    bool launchSyscallTrace = false;

    // Opens a function disassembly window (or focuses an existing one).
    void openFuncDisasm(uint64_t addr, const std::string& name, const std::string& module);

    // Opens the hook editor for `addr`, seeding a default template if empty.
    void openHookEditor(uint64_t addr, const std::string& name, const std::string& existing);
};

// Chrome (defined in toolbar.cpp).
void drawMenuBar(GuiContext& ctx);
void drawToolbarRow(GuiContext& ctx);
void drawStatusBar(GuiContext& ctx, float height);

// Panes (each in its own .cpp).
void drawDisassemblyView(GuiContext& ctx);
void drawRegistersView(GuiContext& ctx);
void drawStackView(GuiContext& ctx);
void drawDumpView(GuiContext& ctx);
void drawCallStackView(GuiContext& ctx);
void drawLogView(GuiContext& ctx);
void drawFunctionsView(GuiContext& ctx);
void drawScriptConsoleView(GuiContext& ctx);
void drawHookEditor(GuiContext& ctx);
void drawFuncDisasmWindows(GuiContext& ctx);
void drawBreakpointsView(GuiContext& ctx);
void drawMemoryMapView(GuiContext& ctx);
void drawThreadsView(GuiContext& ctx);
void drawGadgetsView(GuiContext& ctx);
void drawEmulatorView(GuiContext& ctx);
void drawLaunchDialog(GuiContext& ctx);

// Parses and dispatches a command-bar line (also used by the toolbar buttons).
void dispatchCommandLine(GuiContext& ctx, const std::string& line);

// Applies the x64dbg-inspired dark theme to the current ImGui context.
void applyX64dbgTheme();

// The ImGui/GLFW application. Owns the window and main loop.
class App {
public:
    App(CommandQueue& commands, StateStore& store, const std::string& initialTarget);
    ~App();

    bool init();
    void run();

private:
    void drawFrame();
    void buildDefaultLayout(unsigned int dockspaceId);

    CommandQueue& m_commands;
    StateStore& m_store;
    std::string m_initialTarget;
    GLFWwindow* m_window = nullptr;
    GuiContext* m_ctx = nullptr;
    bool m_launchedInitial = false;
    bool m_layoutBuilt = false;
};

} // namespace x64dbgr
