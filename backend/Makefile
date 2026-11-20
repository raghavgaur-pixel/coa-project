# Trojan Sentinel backend — build with plain `make` (needs a C++17 compiler).
#
#   make            hardened release build  -> build/trojan-sentinel
#   make test       build + run the self-test suite
#   make asan       AddressSanitizer + UndefinedBehaviorSanitizer build and tests
#   make tsan       ThreadSanitizer build (run it and drive the UI to check for races)
#   make run        start the server and open the UI (make run PORT=9000 for another port)
#   make clean

CXX      ?= c++
STD      := -std=c++17
WARN     := -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wcast-qual -Wnon-virtual-dtor
HARDEN   := -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE
LDHARDEN :=
ifeq ($(shell uname),Linux)
  HARDEN   += -fstack-clash-protection
  LDHARDEN += -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
endif
LDLIBS   := -pthread

SRC  := src/engine.cpp src/http.cpp
HDR  := src/engine.hpp src/http.hpp src/json.hpp

all: build/trojan-sentinel

build/trojan-sentinel: src/main.cpp $(SRC) $(HDR) | build
	$(CXX) $(STD) $(WARN) $(HARDEN) -Isrc src/main.cpp $(SRC) -o $@ $(LDHARDEN) $(LDLIBS)

build/selftest: tests/selftest.cpp $(SRC) $(HDR) | build
	$(CXX) $(STD) $(WARN) $(HARDEN) -Isrc tests/selftest.cpp $(SRC) -o $@ $(LDHARDEN) $(LDLIBS)

test: build/selftest
	./build/selftest

SAN := -O1 -g -fno-omit-frame-pointer
asan: | build
	$(CXX) $(STD) $(WARN) $(SAN) -fsanitize=address,undefined -fno-sanitize-recover=undefined -Isrc tests/selftest.cpp $(SRC) -o build/selftest-asan $(LDLIBS)
	$(CXX) $(STD) $(WARN) $(SAN) -fsanitize=address,undefined -fno-sanitize-recover=undefined -Isrc src/main.cpp $(SRC) -o build/trojan-sentinel-asan $(LDLIBS)
	./build/selftest-asan

tsan: | build
	$(CXX) $(STD) $(WARN) $(SAN) -fsanitize=thread -Isrc src/main.cpp $(SRC) -o build/trojan-sentinel-tsan $(LDLIBS)
	@echo "built build/trojan-sentinel-tsan; run it with --www .. and use the UI"

PORT ?= 8080
run: build/trojan-sentinel
	./build/trojan-sentinel --www .. --port $(PORT) --open

build:
	mkdir -p build

clean:
	rm -rf build

.PHONY: all test asan tsan run clean
