<h1>
  <a href="https://aphexcoding.tech/en/products/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/aphexcoding/.github/main/assets/rsv-inspect-dark.png">
      <img src="https://raw.githubusercontent.com/aphexcoding/.github/main/assets/rsv-inspect-light.png" alt="rsv-inspect by Aphex Coding. See what is inside a Sony .RSV file, and what is missing. Read-only, offline, one Python file." width="100%">
    </picture>
  </a>
</h1>

[Install](#install) | [Usage](#usage) | [Example output](#example-output) | [Limitations](#limitations) | [All Aphex Coding programs](https://aphexcoding.tech/en/products/)

A small command-line checker for Sony `.RSV` files: the temporary files a Sony camera leaves on the card when a
recording is interrupted (battery pulled, camera switched off, card removed). It also checks ordinary MP4/MOV files.

**It checks, it does not repair.** It tells you what is in the file and what is missing. It never changes the file.

- One Python file, Python 3.8 or newer, standard library only, no dependencies.
- Works offline. It sends nothing anywhere.
- Reads only the first 4 MB and the last 4 MB of each file, so a 100 GB file takes about the same time as a 10 MB one.

rsv-inspect is made by Aphex Coding, the maker of Lazaclip, a paid Windows program for rebuilding interrupted Sony .RSV recordings into MP4 files: https://rsv.aphexcoding.tech/?src=gh

Lazaclip is a separate, closed-source product with its own license. The MIT license of this repository covers only the code in this repository.

## Install

Pick one:

```bash
pip install .                 # from a clone of this repository; adds the `rsv-inspect` command
python rsv_inspect.py FILE    # or just download rsv_inspect.py and run it
```

## Usage

```bash
rsv-inspect C0001.RSV
rsv-inspect C0001.RSV C0002.RSV --json
rsv-inspect /media/card/PRIVATE/M4ROOT/CLIP           # every *.RSV in the directory
rsv-inspect /media/card --recursive                   # also in subdirectories
rsv-inspect C0001.RSV --model "A7S III"               # camera model, when the file does not store it
```

`--model` accepts a Sony model code (`ILCE-7SM3`, `ILME-FX3`, ...) or one of these names: A1, A6700, A7 III, A7 IV,
A7R V, a7S, a7S II, A7S III, FX3, FX30. A model stored in the file always wins over `--model`.

The output never shows full paths (a path can contain your user name). For a file you name, it shows the file name; for a directory, the path from that directory down (e.g. `CARD1/PRIVATE/M4ROOT/CLIP/C0001.RSV`), so check the folder names before you paste the output into an issue. It does not show serial numbers or GPS data, even when the file contains them.

Exit code: `0` when every file was checked (whatever its state), `2` on an argument error or when a file or a directory cannot be read. Other files on the command line are still checked.

## Example output

```text
$ rsv-inspect C0001.RSV
C0001.RSV
  Size:        6.20 MB (6198765 bytes)
  Container:   mp4 (brand XAVC)
  Codec:       h264
  Resolution:  1920x1080
  Frame rate:  25 fps
  Status:      no_moov - interrupted recording: the index (moov) is missing; the video data is usually still on the card
  Sony:        yes; camera: unknown (not stored in the file; you can pass --model)
  Verdict:     Not tested yet for this camera or recording mode.

From the authors of this tool: Lazaclip, a paid Windows program for rebuilding interrupted Sony .RSV recordings. https://rsv.aphexcoding.tech/?src=gh
```

The last line is printed once, only when at least one file is `no_moov` or `truncated`, and never with `--json`.
The tool does not open a browser.

`--json` prints a list with one entry per file:

```json
[
  {
    "file": "C0001.RSV",
    "size_bytes": 6198765,
    "result": {
      "container": "mp4",
      "brand": "XAVC",
      "codec": "h264",
      "codec_tag": null,
      "width": 1920,
      "height": 1080,
      "fps": 25,
      "duration_estimate_s": null,
      "damage": "no_moov",
      "sony": {
        "detected": true,
        "model": null,
        "model_name": null,
        "model_source": null,
        "mode": null,
        "recoverable_without_reference": null
      }
    }
  }
]
```

A file that cannot be read appears as `{"file": "...", "error": "cannot read file"}`.

## Result fields

| Field | Meaning |
|---|---|
| `container` | `mp4`, `mov` or `unknown` |
| `brand` | major brand from `ftyp` (`XAVC`, `isom`, `qt`, ...) or `null` |
| `codec` | `h264`, `hevc`, another sample-entry code, or `null` |
| `codec_tag` | sample-entry code from the index (`avc1`, `hvc1`, ...); only when the index (`moov`) is present |
| `width`, `height`, `fps` | numbers or `null` |
| `duration_estimate_s` | from the index, only when `damage` is `ok`; otherwise `null` |
| `damage` | see below |
| `sony.detected` | Sony markers found: `XAVC` brand, `rtmd` real-time metadata, or a Sony model name |
| `sony.model`, `sony.model_name` | Sony model code (`ILME-FX3`) and display name (`FX3`), or `null` |
| `sony.model_source` | `file`, `declared` (from `--model`) or `null` |
| `sony.mode` | label of a listed recording mode with the same picture settings, or `null` |
| `sony.recoverable_without_reference` | `true`, `false` or `null`, see below |

`damage`:

- `ok`: the index (`moov`) is complete and has at least one track with a sample description and chunk offsets;
  the media data fits in the file. An empty or garbage `moov` (also a fragmented MP4) gives `unknown`.
- `no_moov`: no index. This is the typical interrupted recording (`.RSV`). The video data is usually still there;
  only the index that players need was never written.
- `truncated`: the file is cut short: the index is cut, the media data is cut while an index exists, or (not
  Sony) there is no index and the media header promises more data than the file holds, e.g. an unfinished copy.
- `unknown`: not an MP4/MOV/RSV structure (for example an HTML error page saved as `.RSV`), or the structure goes
  into the middle of the file, which is not read, and the end of the file does not close it with an index.

`sony.recoverable_without_reference` and the `Verdict` line of the text output:

- `true`: "Lazaclip has rebuilt recordings from this camera and recording mode without a reference file in our
  tests." Set only when the camera model and the recording mode are on the list in `CONFIRMED_NO_REFERENCE_MODES`
  (A7S III: XAVC S 4K 59.94p 4:2:0 8-bit, XAVC S 4K 59.94p 4:2:2 10-bit, XAVC S-I 4K 23.98p, XAVC HS 4K 23.98p;
  FX3: XAVC S 4K 59.94p 4:2:0 8-bit with 2-channel audio) and the codec settings are stored in the file's `rtmd`
  metadata.
- `false`: "Lazaclip needs a reference clip (a short healthy recording from the same camera and settings)." Set when
  the file has Sony `rtmd` metadata but no codec settings in it (for example the original a7S from 2014).
- `null`: "Not tested yet for this camera or recording mode." This is not the same as "impossible". It covers other
  cameras and modes, an unknown camera model (the A7S III does not store its model in `.RSV` files; pass `--model`),
  and the FX3 mode when the number of audio channels is unknown (a `.RSV` without an index does not say).

## How the check works

1. Reads the first 4 MB and the last 4 MB of the file (two reads, nothing else; nothing is written or sent).
2. Walks the top-level boxes (`ftyp`, `mdat`, `moov`, ...). If the chain runs into the unread middle, it looks for
   a `moov` in the last 4 MB that closes the file.
3. With a `moov`: reads the track description (`stsd`, `avcC`/`hvcC`, `stts`, `stco`/`co64`) and checks that the
   index and the data fit in the file.
4. Without a `moov`: looks for Sony `rtmd` metadata at the start of the media data and takes the codec settings
   (SPS) from it; otherwise looks for an SPS or a chain of NAL units in the media data.
5. Sony model: from the XML metadata at the end of a complete file, or from the `rtmd` metadata (FX3). Only the
   model is taken; serial numbers and GPS data are not read into the result.

All loops have limits (box nesting depth 16, 64 `moov` candidates and 4096 chain steps in the tail, 16 parameter
sets per type, 256 SPS parse attempts, 512-byte XML window), so a damaged or hostile file cannot hang the check.

## Limitations

- A `moov` larger than 4 MB, or one that starts before the last 4 MB, may give incomplete codec or size details.
- Without a `moov` the length of the recording is not estimated (`null`): that needs a pass over all the data.
- Without a `moov` and without codec settings in `rtmd` or in the stream (an ordinary MP4 from ffmpeg keeps them
  only in the index), only the codec is reported, not the resolution.
- The camera model of an A7S III `.RSV` is unknown unless you pass `--model`.

## What this tool does not do

- It does not repair anything. It only reads the file and prints what it found.
- It is read-only. It opens the file for reading, reads at most the first 4 MB and the last 4 MB, and makes no changes to your file or to the memory card. It writes nothing to disk.
- It does not connect to the internet. Nothing about your file is sent anywhere.
- It cannot tell whether a recording can be recovered. A file can look fine at the start and at the end and still be damaged in the middle, which this tool never reads.

Tip: before you try any repair program, copy the whole PRIVATE folder from the card to your computer and keep the card as it is.

## No warranty

This tool is provided "as is", without warranty of any kind, as stated in the MIT license (see LICENSE). Its output is an estimate based on two small parts of the file and may be wrong.

## Tests

```bash
python -m unittest -v
```

The tests build small MP4/RSV files in code (healthy, cut index, cut data, 64-bit sizes, Sony `rtmd` with codec
settings and model, HTML pages), run hostile inputs and a deterministic fuzz, check that only two reads of at most
4 MB happen, check statically that the module only opens files for reading and has no network or process access,
and check the command line. No video files are stored in this repository.

Optional tests run only when these environment variables point to files you have:

- `RSV_INSPECT_SAMPLE` (maintainers only): a synthetic `.RSV` sample with a known expected result;
- `RSV_INSPECT_PROBE_JS` (and `node`): the JavaScript checker this tool is a port of; the same bytes go through both
  and the results must be identical;
- `RSV_INSPECT_CAMERA_SAMPLES`: a directory with original camera files, compared the same way.

Most of this code was written with an AI coding assistant (Claude) and is checked with automated tests.

## Trademarks

rsv-inspect is an independent project by Aphex Coding and is not affiliated with, endorsed by or sponsored by Sony. Sony, XAVC, XAVC S, XAVC S-I, XAVC HS and the camera model names mentioned here are trademarks of Sony Group Corporation or its affiliates; they are used only to identify the cameras and the file format this tool reads.

## License

MIT, see [LICENSE](LICENSE).
