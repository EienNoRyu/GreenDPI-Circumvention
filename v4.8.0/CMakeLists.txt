cmake_minimum_required(VERSION 3.20)
project(SingGreenRouterCpp VERSION 4.8.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(WIN32)
    add_executable(SingGreenRouter WIN32 src/main_gui.cpp res/app.rc)
    target_link_libraries(SingGreenRouter PRIVATE
        ws2_32 winhttp iphlpapi comctl32 gdi32 user32 kernel32 shell32 advapi32 ole32)
    if(MINGW)
        target_link_options(SingGreenRouter PRIVATE -municode -static -static-libgcc -static-libstdc++ -s)
    endif()
endif()
