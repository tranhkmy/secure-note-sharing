CXX ?= c++
.PHONY: all test clean
all test clean:
	$(MAKE) -C project_02_source BUILD=../build CXX="$(CXX)" $@
