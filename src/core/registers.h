#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <sys/user.h>

namespace x64dbgr {

// A flat, GUI-friendly snapshot of the x86-64 general purpose registers plus
// RIP and RFLAGS. Mirrors the relevant fields of `user_regs_struct`.
struct Registers {
    uint64_t rax = 0;
    uint64_t rbx = 0;
    uint64_t rcx = 0;
    uint64_t rdx = 0;
    uint64_t rsi = 0;
    uint64_t rdi = 0;
    uint64_t rbp = 0;
    uint64_t rsp = 0;
    uint64_t r8 = 0;
    uint64_t r9 = 0;
    uint64_t r10 = 0;
    uint64_t r11 = 0;
    uint64_t r12 = 0;
    uint64_t r13 = 0;
    uint64_t r14 = 0;
    uint64_t r15 = 0;
    uint64_t rip = 0;
    uint64_t rflags = 0;

    static Registers fromUser(const user_regs_struct& u) {
        Registers r;
        r.rax = u.rax;
        r.rbx = u.rbx;
        r.rcx = u.rcx;
        r.rdx = u.rdx;
        r.rsi = u.rsi;
        r.rdi = u.rdi;
        r.rbp = u.rbp;
        r.rsp = u.rsp;
        r.r8 = u.r8;
        r.r9 = u.r9;
        r.r10 = u.r10;
        r.r11 = u.r11;
        r.r12 = u.r12;
        r.r13 = u.r13;
        r.r14 = u.r14;
        r.r15 = u.r15;
        r.rip = u.rip;
        r.rflags = u.eflags;
        return r;
    }
};

// Decoded RFLAGS status bits, for the registers pane.
struct Flag {
    const char* name;
    uint32_t bit;
};

inline std::array<Flag, 8> rflagsBits() {
    return {{
        {"CF", 0},
        {"PF", 2},
        {"AF", 4},
        {"ZF", 6},
        {"SF", 7},
        {"TF", 8},
        {"IF", 9},
        {"OF", 11},
    }};
}

} // namespace x64dbgr
