// C++ exceptions: the unwinder restores registers and jumps to a landing pad, which reaches
// translated code as a return to an address the caller did not expect.
#include <cstdio>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

struct Guard {
    const char *name;
    ~Guard() { std::printf("unwound %s\n", name); }
};

__attribute__((noinline)) static int risky(int depth) {
    Guard guard{depth % 2 ? "odd" : "even"};
    if (depth == 0) throw std::runtime_error("bottom reached");
    return risky(depth - 1) + 1;
}

int main() {
    std::map<std::string, std::vector<int>> table;
    for (int i = 0; i < 100; i++) table["k" + std::to_string(i % 7)].push_back(i * i);
    long sum = 0;
    for (auto &entry : table) sum += static_cast<long>(entry.second.size()) * entry.second.back() + static_cast<long>(entry.first.size());
    std::printf("sum %ld\n", sum);
    for (int round = 0; round < 3; round++) {
        try {
            std::printf("returned %d\n", risky(round == 1 ? -1000 + 1003 : 4));
        } catch (const std::exception &e) {
            std::printf("caught: %s\n", e.what());
        }
    }
    return 0;
}
