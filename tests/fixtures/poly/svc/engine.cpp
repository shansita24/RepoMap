#include <string>
#include "engine.h"

namespace engine {

class Runner {
public:
    std::string execute(const std::string &cmd);
};

struct Config {
    int workers;
};

std::string Runner::execute(const std::string &cmd) {
    return cmd;
}

int start(int argc, char **argv) {
    Runner r;
    return r.execute("noop").size();
}

}  // namespace engine
