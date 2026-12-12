cmake_minimum_required(VERSION 3.20)
project(hexwallet_psbt_audit LANGUAGES C CXX)
include(../bitcoin_audit.cmake)
add_bitcoin_audit(psbt_audit)
