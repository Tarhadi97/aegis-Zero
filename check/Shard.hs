-- Format shard teks (spec bagian 4), diurai ketat.
module Shard (ShardRec (..), formatShard, parseShard) where

import Crc (crc32)
import Data.Bits (shiftR, (.&.))
import Data.Char (isHexDigit)
import Data.Word (Word8)
import Hex (hexDec, hexEnc)

data ShardRec = ShardRec {sK :: Int, sX :: Int, sId :: [Word8], sData :: [Word8]} deriving (Eq, Show)

crcOf :: Int -> Int -> [Word8] -> [Word8] -> [Word8]
crcOf k x i d = [fromIntegral (c `shiftR` s .&. 255) | s <- [24, 16, 8, 0]]
  where c = crc32 (fromIntegral k : fromIntegral x : i ++ d)

formatShard :: ShardRec -> String
formatShard (ShardRec k x i d) =
  "AEGIS3S:" ++ show k ++ ":" ++ show x ++ ":" ++ hexEnc i ++ ":" ++ hexEnc d ++ ":" ++ hexEnc (crcOf k x i d)

isWs :: Char -> Bool
isWs c = c == ' ' || c == '\t' || c == '\r' || c == '\n'

trimWs :: String -> String
trimWs = f . f where f = reverse . dropWhile isWs

splitColon :: String -> [String]
splitColon s = case break (== ':') s of
  (a, []) -> [a]
  (a, _ : rest) -> a : splitColon rest

num :: String -> Maybe Int
num s
  | null s || length s > 3 || head' s == '0' || any (\c -> c < '0' || c > '9') s = Nothing
  | otherwise = Just (foldl (\a c -> a * 10 + fromEnum c - fromEnum '0') 0 s)
  where head' (c : _) = c
        head' [] = '0'

hexN :: Int -> String -> Bool
hexN n s = length s == n && all isHexDigit s

parseShard :: String -> Maybe ShardRec
parseShard text = case splitColon (trimWs text) of
  ["AEGIS3S", ks, xs, ih, dh, ch] -> do
    k <- num ks
    x <- num xs
    if k < 2 || k > 255 || x < 1 || x > 255 || not (hexN 16 ih && hexN 64 dh && hexN 8 ch)
      then Nothing
      else do
        i <- hexDec ih
        d <- hexDec dh
        c <- hexDec ch
        if c == crcOf k x i d then Just (ShardRec k x i d) else Nothing
  _ -> Nothing
