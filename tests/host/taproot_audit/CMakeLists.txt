cmake_minimum_required(VERSION 3.20)
project(hexwallet_taproot_audit LANGUAGES C CXX)
include(../bitcoin_audit.cmake)
add_bitcoin_audit(taproot_audit)
