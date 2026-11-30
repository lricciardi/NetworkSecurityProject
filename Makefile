CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -pthread

COMMON = utils.o ssh.o bank.o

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
