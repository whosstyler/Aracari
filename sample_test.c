// A small demo target for poking at in Aracari: a few named functions, some
// console output, a password check, and a loop.
//
//   gcc -O0 -no-pie -o sample_test sample_test.c
//   ./build/aracari ./sample_test            (or pass a guess: ./sample_test aracari)
#include <stdio.h>
#include <string.h>

static int add(int a, int b) {
    return a + b;
}

static int square(int x) {
    return x * x;
}

static long factorial(int n) {
    long r = 1;
    for (int i = 2; i <= n; i++)
        r *= i;
    return r;
}

static int check_password(const char *s) {
    return strcmp(s, "aracari") == 0;
}

int main(int argc, char **argv) {
    printf("=== Aracari sample target ===\n");

    int a = add(3, 4);
    int b = square(a);
    long f = factorial(6);
    printf("add(3,4)=%d  square(%d)=%d  6!=%ld\n", a, a, b, f);

    const char *pw = argc > 1 ? argv[1] : "guess";
    printf(check_password(pw) ? "password ok: %s\n" : "wrong password: %s\n", pw);

    int sum = 0;
    for (int i = 0; i < 10; i++)
        sum = add(sum, square(i));
    printf("sum of squares 0..9 = %d\n", sum);

    return sum & 0xff;
}
