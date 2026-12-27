module Main (main) where

import Crc (crc32)
import Gf (inv, mul)
import Hex (hexDec)
import System.Environment (getArgs)
import System.Exit (ExitCode (ExitFailure), exitFailure, exitWith)
import System.IO (IOMode (ReadMode), hClose, hGetContents, hSetEncoding, openFile, utf8)
import Table (tableRows)
import Vec (shardCases, verifyFile)

readUtf8 :: FilePath -> IO String
readUtf8 p = do
  h <- openFile p ReadMode
  hSetEncoding h utf8
  s <- hGetContents h
  length s `seq` hClose h
  return s

selftest :: Bool
selftest =
  mul 0x57 0x83 == 0xc1 && mul 0x57 0x13 == 0xfe && inv 0x53 == 0xca
    && crc32 (map (fromIntegral . fromEnum) "123456789") == 0xcbf43926
    && hexDec "00ff" == Just [0, 255] && hexDec "0g" == Nothing && hexDec "abc" == Nothing

main :: IO ()
main = do
  args <- getArgs
  case args of
    ["table"] -> mapM_ putStrLn tableRows
    ["selftest"] ->
      if selftest then putStrLn "OK: jawaban baku GF, CRC dan hex (Haskell)" else putStrLn "GAGAL: selftest" >> exitFailure
    ["verify", p] -> do
      t <- readUtf8 p
      case verifyFile t of
        Right c -> putStrLn ("OK: " ++ show c ++ " vektor cocok (Haskell)")
        Left e -> putStrLn ("GAGAL " ++ e) >> exitFailure
    ["shards-verify", p] -> do
      t <- readUtf8 p
      case shardCases t of
        Right c -> putStrLn ("OK: " ++ show c ++ " kasus shard cocok (Haskell)")
        Left e -> putStrLn ("GAGAL " ++ e) >> exitFailure
    _ -> putStrLn "pakai: aegis-check table | selftest | verify BERKAS | shards-verify BERKAS" >> exitWith (ExitFailure 2)
