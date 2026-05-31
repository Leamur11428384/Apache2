CXX = g++
CXXFLAGS = -std=c++17 -Wall -O2
TARGET = log_parser.exe
SRC = log_parser.cpp

all:
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET) apache_logs.sqlite apache_logs.db import_logs.sql