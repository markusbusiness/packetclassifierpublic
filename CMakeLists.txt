cmake_minimum_required(VERSION 3.14)
project(PacketClassifier VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Header-only library
add_library(classifier INTERFACE)
target_include_directories(classifier INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Example / functional tests
add_executable(example src/example.cpp)
target_link_libraries(example PRIVATE classifier)

# PCAP Analyzer utility (requires libpcap)
find_library(PCAP_LIB pcap)
if(PCAP_LIB)
    add_executable(pcap_analyzer src/pcap_analyzer.cpp)
    target_link_libraries(pcap_analyzer PRIVATE classifier ${PCAP_LIB})
else()
    message(STATUS "libpcap not found — pcap_analyzer will not be built")
endif()

# Install headers
install(DIRECTORY include/ DESTINATION include/classifier)
