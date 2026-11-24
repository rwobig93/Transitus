# H.264 test clips

Annex B clips the graphics decoder tests (`src/graphics/decoder.rs`) decode. Made with FFmpeg and x264 from the `alpine:3.22` image (`apk add ffmpeg`), from `-f lavfi -i testsrc2=size=72x40:rate=10`, SEI units removed (`-bsf:v filter_units=remove_types=6`)

| file | x264 settings | content |
|---|---|---|
| main-cabac.h264 | `-frames:v 3 -pix_fmt yuv420p -profile:v main -x264-params bframes=0:cabac=1:aud=1:threads=1:keyint=30:ref=1:scenecut=0` | Main profile, CABAC, IDR then two P pictures, cropped from 80x48 to 72x40 |
| high-8x8.h264 | `-frames:v 1 -pix_fmt yuv420p -profile:v high -x264-params bframes=0:cabac=1:8x8dct=1:aud=1:threads=1` | High profile, 8x8 transform, one IDR picture |
| high422.h264 | `-frames:v 1 -pix_fmt yuv422p -profile:v high422 -x264-params bframes=0:aud=1:threads=1` | High 4:2:2, one IDR picture the pipeline refuses |

The expected picture hashes in the tests are the SHA-256 of each picture of `ffmpeg -i <clip> -f rawvideo -pix_fmt yuv420p`
