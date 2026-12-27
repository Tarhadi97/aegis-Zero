module Hex (hexEnc, hexDec) where

import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import Data.Char (intToDigit)
import Data.Word (Word8)

hexEnc :: [Word8] -> String
hexEnc = concatMap (\b -> [intToDigit (fromIntegral (b `shiftR` 4)), intToDigit (fromIntegral (b .&. 15))])

nib :: Char -> Maybe Word8
nib c
  | c >= '0' && c <= '9' = Just (fromIntegral (fromEnum c - fromEnum '0'))
  | c >= 'a' && c <= 'f' = Just (fromIntegral (fromEnum c - fromEnum 'a' + 10))
  | c >= 'A' && c <= 'F' = Just (fromIntegral (fromEnum c - fromEnum 'A' + 10))
  | otherwise = Nothing

-- Ketat: panjang genap, hanya digit hex ASCII.
hexDec :: String -> Maybe [Word8]
hexDec [] = Just []
hexDec (a : b : rest) = do
  h <- nib a
  l <- nib b
  t <- hexDec rest
  Just (((h `shiftL` 4) .|. l) : t)
hexDec _ = Nothing
