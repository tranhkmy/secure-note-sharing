CXX ?= c++
CPPFLAGS += -Iinclude -isystem third_party
CXXFLAGS ?= -O2
CXXFLAGS += -std=c++17 -Wall -Wextra -Wpedantic
BUILD := build
SRC := src
TEST_DIR := ../project_02_test

# ---- External libraries: OpenSSL 3 (libcrypto) and SQLite 3 -------------------------------
# OPENSSL_PREFIX can be given on the command line: make OPENSSL_PREFIX=/path/to/openssl
# Otherwise the first existing directory below is used (source build, MacPorts, Homebrew).
ifeq ($(origin OPENSSL_PREFIX), undefined)
OPENSSL_PREFIX := $(firstword $(wildcard $(HOME)/.local/openssl-3.5 /opt/local/libexec/openssl3 \
                    /usr/local/opt/openssl@3 /opt/homebrew/opt/openssl@3))
endif
ifneq ($(strip $(OPENSSL_PREFIX)),)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
OPENSSL_LIBDIR := $(firstword $(wildcard $(OPENSSL_PREFIX)/lib64/libcrypto.* $(OPENSSL_PREFIX)/lib/libcrypto.*))
ifneq ($(OPENSSL_LIBDIR),)
OPENSSL_LIBDIR := $(patsubst %/,%,$(dir $(OPENSSL_LIBDIR)))
LDFLAGS += -L$(OPENSSL_LIBDIR) -Wl,-rpath,$(OPENSSL_LIBDIR)
endif
endif
LDLIBS += -lcrypto -lsqlite3 -pthread

# ---- Sources ------------------------------------------------------------------------------
SERVER_SRC := $(wildcard $(SRC)/server/*.cpp)
CLIENT_SRC := $(wildcard $(SRC)/client/*.cpp)
CRYPTO_SRC := $(wildcard $(SRC)/crypto/*.cpp)
SHARING_SRC := $(wildcard $(SRC)/sharing/*.cpp)
MAIN_SRC := $(SRC)/server/main.cpp $(SRC)/client/main.cpp
MODULE_SRC := $(filter-out $(MAIN_SRC),$(SERVER_SRC) $(CLIENT_SRC) $(CRYPTO_SRC) $(SHARING_SRC))

# Each .cpp is compiled once into build/obj (httplib.h is large; this keeps rebuilds fast).
obj = $(patsubst $(SRC)/%.cpp,$(BUILD)/obj/%.o,$(1))
SERVER_LIB_OBJ := $(call obj,$(filter-out $(MAIN_SRC),$(SERVER_SRC)))
ENCODING_OBJ := $(call obj,$(SRC)/server/encoding.cpp)
SERVER_OBJ := $(call obj,$(SERVER_SRC) $(CRYPTO_SRC) $(SHARING_SRC))
CLIENT_OBJ := $(call obj,$(CLIENT_SRC) $(CRYPTO_SRC) $(filter-out $(SRC)/sharing/share_routes.cpp,$(SHARING_SRC)) $(SRC)/server/encoding.cpp)
MODULE_OBJ := $(call obj,$(MODULE_SRC))

.PHONY: all test clean
all: $(BUILD)/server $(BUILD)/client

$(BUILD)/obj/%.o: $(SRC)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/obj/test/%.o: $(TEST_DIR)/%.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/server: $(SERVER_OBJ)
	$(CXX) $(CXXFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/client: $(CLIENT_OBJ)
	$(CXX) $(CXXFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/smoke_test: $(BUILD)/obj/test/smoke_test.o $(MODULE_OBJ)
	$(CXX) $(CXXFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/server_test: $(BUILD)/obj/test/server_test.o $(call obj,$(filter-out $(MAIN_SRC),$(SERVER_SRC)) $(CRYPTO_SRC) $(SHARING_SRC))
	$(CXX) $(CXXFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/sharing_test: $(BUILD)/obj/test/sharing_test.o $(MODULE_OBJ)
	$(CXX) $(CXXFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/crypto_test: $(BUILD)/obj/test/crypto_test.o $(call obj,$(CRYPTO_SRC) $(SRC)/server/encoding.cpp)
	$(CXX) $(CXXFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

$(BUILD)/integration_test: $(BUILD)/obj/test/integration_test.o $(MODULE_OBJ)
	$(CXX) $(CXXFLAGS) $^ $(LDFLAGS) $(LDLIBS) -o $@

test: all $(BUILD)/smoke_test $(BUILD)/server_test $(BUILD)/sharing_test $(BUILD)/crypto_test $(BUILD)/integration_test
	$(BUILD)/smoke_test
	$(BUILD)/server_test
	$(BUILD)/sharing_test
	$(BUILD)/crypto_test
	$(BUILD)/integration_test
	$(BUILD)/server --version
	$(BUILD)/client --version

clean:
	rm -rf $(BUILD)

-include $(shell find $(BUILD)/obj -name '*.d' 2>/dev/null)
