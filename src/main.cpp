#include <string>
#include <thread>

#include "core/debug_engine.h"
#include "gui/app.h"
#include "ipc/command_queue.h"

int main(int argc, char** argv) {
    using namespace x64dbgr;

    std::string initialTarget;
    if (argc > 1) {
        initialTarget = argv[1];
    }

    CommandQueue commands;
    StateStore store;

    // The engine owns the tracee and must do all ptrace/waitpid on one thread.
    DebugEngine engine(commands, store);
    std::thread engineThread([&] { engine.run(); });

    App app(commands, store, initialTarget);
    if (!app.init()) {
        Command quit;
        quit.type = CommandType::Quit;
        commands.push(quit);
        engineThread.join();
        return 1;
    }

    app.run(); // pushes Quit when the window closes
    engineThread.join();
    return 0;
}
