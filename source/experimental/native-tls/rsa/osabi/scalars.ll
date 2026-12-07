; SPDX-FileCopyrightText: 2026 Muhammad H. Ali
; SPDX-License-Identifier: MIT
; The native OS calls signal errors by returning a negative scalar. Clyth
; checks the scalar before use. The second ABI field indicates completion.
declare i32 @rs_extent()
declare i32 @rs_octet()
declare i32 @rs_clock(i32)
declare i32 @rs_deadline(i32)
define {i32,i1} @k.result.rsaos.rsaKeyExtent() {
  %v = call i32 @rs_extent()
  %r = insertvalue {i32,i1} {i32 0, i1 true}, i32 %v, 0
  ret {i32,i1} %r
}
define {i32,i1} @k.result.rsaos.rsaPrivateOctet() {
  %v = call i32 @rs_octet()
  %r = insertvalue {i32,i1} {i32 0, i1 true}, i32 %v, 0
  ret {i32,i1} %r
}
define {i32,i1} @k.result.rsaos.rsaNowDecimal(i32 %offset) {
  %v = call i32 @rs_clock(i32 %offset)
  %r = insertvalue {i32,i1} {i32 0, i1 true}, i32 %v, 0
  ret {i32,i1} %r
}
define {i32,i1} @k.result.rsaos.rsaArmDeadline(i32 %armed) {
  %v = call i32 @rs_deadline(i32 %armed)
  %r = insertvalue {i32,i1} {i32 0, i1 true}, i32 %v, 0
  ret {i32,i1} %r
}
