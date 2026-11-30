CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -pthread

COMMON = sha256.o hmac.o rng.o net.o cipher.o handshake.o protocol.o channel.o bank.o session.o

all: bank_server client tests

bank_server: server.o $(COMMON)
	$(CXX) $(CXXFLAGS) -o $@ $^

client: client.o $(COMMON)
	$(CXX) $(CXXFLAGS) -o $@ $^

tests: tests.o $(COMMON)
	$(CXX) $(CXXFLAGS) -o $@ $^

%.o: %.cpp *.h
	$(CXX) $(CXXFLAGS) -c $<

test: tests
	./tests

clean:
	rm -f *.o bank_server client tests

.PHONY: all test clean
