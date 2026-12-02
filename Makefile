CXX = g++
# -Iutils lets any file just #include "utils.h", "ecc.h", "aes.h", "pkc.h" without a path
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -pthread -Iutils
# GMP is only used for big number math in the ECC code (sudo apt install libgmp-dev)
LDLIBS = -lgmpxx -lgmp

# crypto building blocks (utils folder) + the protocol/bank code
CRYPTO = utils/utils.o utils/ecc.o utils/aes.o utils/paillier.o utils/pkc.o
COMMON = $(CRYPTO) ssh.o bank.o

all: bank_server client tests aes_test paillier_test pkc_test

bank_server: server.o $(COMMON)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDLIBS)

client: client.o $(COMMON)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDLIBS)

tests: tests.o $(COMMON)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDLIBS)

aes_test: utils/utils_tests/aes_test.o $(CRYPTO)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDLIBS)

paillier_test: utils/utils_tests/paillier_test.o $(CRYPTO)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDLIBS)

pkc_test: utils/utils_tests/pkc_test.o $(CRYPTO)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.cpp $(wildcard *.h utils/*.h)
	$(CXX) $(CXXFLAGS) -c $< -o $@

test: tests aes_test paillier_test pkc_test
	./aes_test
	./paillier_test
	./pkc_test
	./tests

clean:
	rm -f *.o utils/*.o utils/utils_tests/*.o bank_server client tests aes_test paillier_test pkc_test

.PHONY: all test clean
