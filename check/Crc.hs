-- CRC-32 ISO-HDLC (zlib), ditulis ulang tanpa pustaka.
module Crc (crc32) where

import Data.Array.Unboxed (UArray, listArray, (!))
import Data.Bits (complement, shiftR, testBit, xor, (.&.))
import Data.List (foldl')
import Data.Word (Word32, Word8)

crcTable :: UArray Word8 Word32
crcTable = listArray (0, 255) [go (8 :: Int) (fromIntegral n) | n <- [0 .. 255 :: Int]]
  where
    go 0 c = c
    go i c = go (i - 1) (if testBit c 0 then 0xedb88320 `xor` (c `shiftR` 1) else c `shiftR` 1)

crc32 :: [Word8] -> Word32
crc32 = complement . foldl' step 0xffffffff
  where
    step c b = (crcTable ! (fromIntegral (c .&. 0xff) `xor` b)) `xor` (c `shiftR` 8)
