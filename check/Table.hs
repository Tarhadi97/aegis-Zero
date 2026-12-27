-- Tabel lengkap GF(256): 256 baris perkalian + 1 baris kebalikan (format sama dengan Rust dan JS).
module Table (tableRows) where

import Data.Word (Word8)
import Gf (inv, mul)
import Hex (hexEnc)

tableRows :: [String]
tableRows = [hexEnc [mul a b | b <- [0 .. 255 :: Word8]] | a <- [0 .. 255 :: Word8]] ++ [hexEnc (map inv [0 .. 255 :: Word8])]
