export default function normalize(brainKey) {
    if (typeof brainKey !== "string") {
        throw new Error("string required for brainKey");
    }
    // EVID-4 / AX-R16: NFC-normalize before whitespace folding.
    brainKey = brainKey.normalize("NFC").trim();
    return brainKey.split(/[\t\n\v\f\r ]+/).join(" ");
}
