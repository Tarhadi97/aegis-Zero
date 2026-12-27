-- Shamir k-dari-n atas GF(256), titik x = 1..n. Murni (tanpa efek samping).
module Shamir (Shard, shardsFor, combine) where

import Data.Bits (xor)
import Data.Word (Word8)
import Gf (inv, mul)

type Shard = (Word8, [Word8])

-- f(x) = s + c1*x + c2*x^2 + ... ; cs = [c1, c2, ...]
evalAt :: Word8 -> Word8 -> [Word8] -> Word8
evalAt x s cs = foldr (\c acc -> mul x (c `xor` acc)) 0 cs `xor` s

-- coeffs: untuk tiap byte rahasia, daftar [c1 .. c(k-1)]
shardsFor :: Int -> [Word8] -> [[Word8]] -> [Shard]
shardsFor n secret coeffs =
  [ (fromIntegral x, zipWith (evalAt (fromIntegral x)) secret coeffs)
  | x <- [1 .. n] ]

-- Interpolasi Lagrange di x = 0.
combine :: [Shard] -> [Word8]
combine shards = foldr (zipWith xor) (repeat 0) [map (mul w) y | ((_, y), w) <- zip shards ws]
  where
    ws = [ foldl (\acc (xj, _) -> mul acc (mul xj (inv (xi `xor` xj)))) 1
                 [s | (j, s) <- zip [0 :: Int ..] shards, j /= i]
         | (i, (xi, _)) <- zip [0 ..] shards ]
