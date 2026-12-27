-- GF(2^8) polinomial AES (0x11b), dibuat DENGAN CARA BERBEDA dari versi Rust:
-- tabel log/antilog dengan pembangkit 3, bukan perkalian bit demi bit.
module Gf (mul, inv, exps) where

import Data.Array.Unboxed (UArray, array, listArray, (!))
import Data.Bits (shiftL, testBit, xor)
import Data.Word (Word8)

xtime :: Word8 -> Word8
xtime a = (a `shiftL` 1) `xor` (if testBit a 7 then 0x1b else 0)

-- 3^i untuk i = 0..254 mencakup seluruh elemen tak-nol.
exps :: UArray Int Word8
exps = listArray (0, 254) (take 255 (iterate (\x -> x `xor` xtime x) 1))

logs :: UArray Word8 Int
logs = array (1, 255) [(exps ! i, i) | i <- [0 .. 254]]

mul :: Word8 -> Word8 -> Word8
mul 0 _ = 0
mul _ 0 = 0
mul a b = exps ! ((logs ! a + logs ! b) `mod` 255)

inv :: Word8 -> Word8
inv 0 = 0
inv a = exps ! ((255 - logs ! a) `mod` 255)
