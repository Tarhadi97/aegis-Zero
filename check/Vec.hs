-- Memeriksa baris vektor: dari pita acak, Haskell membuat ulang rahasia, koefisien, id dan SEMUA shard,
-- lalu membandingkan dengan teks shard di vektor dan menggabungkan setiap himpunan bagian k.
module Vec (verifyFile, shardCases) where

import Data.List (subsequences)
import Hex (hexDec)
import Shamir (combine, shardsFor)
import Shard (ShardRec (..), formatShard, parseShard)

chunks :: Int -> [a] -> [[a]]
chunks _ [] = []
chunks n xs = let (a, b) = splitAt n xs in a : chunks n b

readInt :: String -> Maybe Int
readInt s | not (null s) && all (\c -> c >= '0' && c <= '9') s = Just (foldl (\a c -> a * 10 + fromEnum c - fromEnum '0') 0 s)
          | otherwise = Nothing

splitSp :: String -> [String]
splitSp s = case break (== ' ') s of
  (a, []) -> [a]
  (a, _ : r) -> a : splitSp r

verifyLine :: String -> Either String ()
verifyLine line = case splitSp line of
  (ks : ns : _ : _ : _ : _ : _ : tapeH : _ : shs) -> do
    k <- maybe (Left "k") Right (readInt ks)
    n <- maybe (Left "n") Right (readInt ns)
    tape <- maybe (Left "pita") Right (hexDec tapeH)
    if length tape /= 32 + 32 * (k - 1) + 36 then Left "panjang pita" else Right ()
    if length shs /= n then Left "jumlah shard" else Right ()
    let (secret, r1) = splitAt 32 tape
        (cs, r2) = splitAt (32 * (k - 1)) r1
        ident = take 8 r2
        coeffs = chunks (k - 1) cs
        mine = [ShardRec k (fromIntegral x) ident y | (x, y) <- shardsFor n secret coeffs]
    if map formatShard mine /= shs then Left "shard berbeda dari yang dibuat Haskell" else Right ()
    parsed <- maybe (Left "shard tidak terurai") Right (mapM parseShard shs)
    let subsets = [s | s <- subsequences parsed, length s == k]
        back s = combine [(fromIntegral (sX r), sData r) | r <- s]
    if all (\s -> back s == secret) subsets then Right () else Left "penggabungan salah"
  _ -> Left "baris rusak"

verifyFile :: String -> Either String Int
verifyFile txt = go (1 :: Int) (filter (not . null) (lines txt))
  where
    go i [] = Right (i - 1)
    go i (l : ls) = case verifyLine l of
      Left e -> Left ("baris " ++ show i ++ ": " ++ e)
      Right () -> go (i + 1) ls

-- Berkas kasus shard: "ok <shard>" atau "bad <shard>".
shardCases :: String -> Either String Int
shardCases txt = go (0 :: Int) (lines txt)
  where
    go i [] = Right i
    go i (l : ls) =
      let (tag, rest) = break (== ' ') l
          s = drop 1 rest
          good = maybe False (const True) (parseShard s)
       in if good == (tag == "ok") then go (i + 1) ls else Left ("shard " ++ take 60 s ++ ": diharapkan " ++ tag)
