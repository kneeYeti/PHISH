import {cp, mkdir, readFile} from "node:fs/promises";
import {join, resolve} from "node:path";

const target = process.argv[2];
if (!target) throw new Error("Usage: node build.mjs <new-output-directory>");
const here = new URL("./", import.meta.url);
for (const name of ["engine.mjs", "parsing.mjs", "findings.mjs", "dist/references.mjs"]) {
  const [website, extension] = await Promise.all(["website", "extension"].map(packageName =>
    readFile(new URL(packageName + "/core/" + name, here))));
  if (!website.equals(extension)) throw new Error("Engine copies differ: " + name);
}
const output = resolve(target);
await mkdir(output);
for (const name of ["website", "extension"]) await cp(new URL(name + "/", here), join(output, name),
  {recursive: true, force: false, errorOnExist: true});
console.log("Built website/ and extension/ in the requested output directory.");
