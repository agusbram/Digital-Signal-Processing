# ESP-IDF project: real-time AES-128 encryption of a signal acquired with the ESP32.
# Built with ESP-IDF 6.0.1:  idf.py set-target esp32  and  idf.py build
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(aes_signal_encryption)
