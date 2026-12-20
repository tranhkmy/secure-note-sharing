CXX ?= c++
CPPFLAGS += -Iinclude
CXXFLAGS ?= -O2
CXXFLAGS += -std=c++17 -Wall -Wextra -Wpedantic
BUILD := build
SRC := src
SERVER_SRC := $(wildcard $(SRC)/server/*.cpp)
CLIENT_SRC := $(wildcard $(SRC)/client/*.cpp)
CRYPTO_SRC := $(wildcard $(SRC)/crypto/*.cpp)
SHARING_SRC := $(wildcard $(SRC)/sharing/*.cpp)
MODULE_SRC := $(filter-out $(SRC)/server/main.cpp $(SRC)/client/main.cpp,$(SERVER_SRC) $(CLIENT_SRC) $(CRYPTO_SRC) $(SHARING_SRC))
HEADERS := $(wildcard include/notes/*.hpp)
.PHONY: all test clean
all: $(BUILD)/server $(BUILD)/client
$(BUILD):
	mkdir -p $@
$(BUILD)/server: $(SERVER_SRC) $(CRYPTO_SRC) $(SHARING_SRC) $(HEADERS) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(filter %.cpp,$^) $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/client: $(CLIENT_SRC) $(CRYPTO_SRC) $(SHARING_SRC) $(HEADERS) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(filter %.cpp,$^) $(LDFLAGS) $(LDLIBS) -o $@
$(BUILD)/smoke_test: ../project_02_test/smoke_test.cpp $(MODULE_SRC) $(HEADERS) | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(filter %.cpp,$^) $(LDFLAGS) $(LDLIBS) -o $@
test: all $(BUILD)/smoke_test
	./$(BUILD)/smoke_test
	./$(BUILD)/server
	./$(BUILD)/client
clean:
	rm -rf $(BUILD)
