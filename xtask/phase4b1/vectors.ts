import { extractAndSubstitute } from '../../src/sandbox/credential-extract.js'
import {
  uriEncode,
  canonicalQueryString,
  canonicalUri,
} from '../../src/sandbox/aws-sigv4.js'
const cases: [string, string, boolean][] = [
  ['key=abc key=abcdef duplicate=abcdef duplicate=abc', 'key=(\\w+)', true],
  ['key=abc duplicate=abc', 'key=(\\w+)', false],
  ['key=abc duplicate=abc', 'key=(\\w+)', true],
  ['key=长字符串 duplicate=长字符串', 'key=(\\S+)', true],
  ['key=abc key=abc', 'key=(\\w+)', true],
]
console.log(
  JSON.stringify({
    extract: cases.map(
      ([text, pattern, maskDuplicates]) =>
        extractAndSubstitute(text, pattern, (_, i) => `fake_${i}`, {
          maskDuplicates,
        })?.fakeContent,
    ),
    encode: uriEncode("!'()* +/"),
    query: canonicalQueryString('z=+&a=%20&a=!&bad=%ZZ'),
    uri: canonicalUri('/a//b/../%2f/', 'iam'),
    s3: canonicalUri('/a//b/../%2f/', 's3'),
  }),
)
