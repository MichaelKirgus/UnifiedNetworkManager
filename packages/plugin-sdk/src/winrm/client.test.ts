/**
 * WS-Man client helpers: envelope construction, response parsing, challenge
 * token extraction. The parse tests use the REAL server fixture captured
 * during the 2026-12-19 spike (create_shell_response.xml from the VM at
 * 10.36.3.2) plus synthetic shapes for the rest.
 */

import {
  buildEnvelope,
  escapeXml,
  extractChallengeToken,
  parseCommandId,
  parseFault,
  parseReceiveResponse,
  parseShellId,
  SHELL_CMD_URI,
  A_TRANSFER_CREATE,
} from './client';

/** Real Create-Shell response from the spike VM (Win 11 Pro 26300). */
const CREATE_SHELL_FIXTURE = Buffer.from(
  '<s:Envelope xml:lang="de-DE" xmlns:s="http://www.w3.org/2003/05/soap-envelope" ' +
  'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" ' +
  'xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" ' +
  'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" ' +
  'xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" ' +
  'xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">' +
  '<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action></s:Header>' +
  '<s:Body><x:ResourceCreated><a:Address>http://10.36.3.2:5985/wsman</a:Address>' +
  '<a:ReferenceParameters><w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>' +
  '<w:SelectorSet><w:Selector Name="ShellId">85D0D25E-BE3D-412E-8804-17C8669C61CA</w:Selector></w:SelectorSet>' +
  '</a:ReferenceParameters></x:ResourceCreated>' +
  '<rsp:Shell><rsp:ShellId>85D0D25E-BE3D-412E-8804-17C8669C61CA</rsp:ShellId>' +
  '<rsp:Owner>DESKTOP-I56TGIA\\Agent</rsp:Owner></rsp:Shell></s:Body></s:Envelope>',
  'utf8',
);

describe('escapeXml', () => {
  it('escapes & < >', () => {
    expect(escapeXml('a & b < c > d')).toBe('a &amp; b &lt; c &gt; d');
  });
});

describe('buildEnvelope', () => {
  it('contains action, resource URI, selector, options and timeout', () => {
    const env = buildEnvelope('http://h:5985/wsman', A_TRANSFER_CREATE, SHELL_CMD_URI,
      '<rsp:Shell/>', { shellId: 'abc', options: { WINRS_CODEPAGE: '65001' }, opTimeoutSec: 45 });
    expect(env).toContain('<a:Action mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action>');
    expect(env).toContain(`<w:ResourceURI mustUnderstand="true">${SHELL_CMD_URI}</w:ResourceURI>`);
    expect(env).toContain('<w:Selector Name="ShellId">abc</w:Selector>');
    expect(env).toContain('<w:Option Name="WINRS_CODEPAGE">65001</w:Option>');
    expect(env).toContain('<w:OperationTimeout>PT45S</w:OperationTimeout>');
    expect(env).toContain('<w:MaxEnvelopeSize mustUnderstand="true">153600</w:MaxEnvelopeSize>');
    expect(env).toContain('role/anonymous');
    // unique message IDs
    const env2 = buildEnvelope('http://h:5985/wsman', A_TRANSFER_CREATE, SHELL_CMD_URI, '<rsp:Shell/>');
    const id1 = /uuid:([^<]+)/.exec(env)![1];
    const id2 = /uuid:([^<]+)/.exec(env2)![1];
    expect(id1).not.toBe(id2);
  });

  it('escapes XML metacharacters in body-injected values', () => {
    const env = buildEnvelope('http://h', 'A', 'R', '<x/>', { shellId: 'a&b<c' });
    expect(env).toContain('a&amp;b&lt;c');
  });
});

describe('parseShellId', () => {
  it('extracts the selector text from the real server fixture', () => {
    expect(parseShellId(CREATE_SHELL_FIXTURE)).toBe('85D0D25E-BE3D-412E-8804-17C8669C61CA');
  });

  it('returns null when absent', () => {
    expect(parseShellId(Buffer.from('<s:Envelope/>'))).toBeNull();
  });
});

describe('parseCommandId', () => {
  it('extracts the CommandId element text', () => {
    const body = Buffer.from(
      '<s:Envelope><s:Body><rsp:CommandResponse>' +
      '<rsp:CommandId>073E3F9E-1111-2222-3333-444455556666</rsp:CommandId>' +
      '</rsp:CommandResponse></s:Body></s:Envelope>', 'utf8');
    expect(parseCommandId(body)).toBe('073E3F9E-1111-2222-3333-444455556666');
  });
});

describe('parseReceiveResponse', () => {
  it('parses streams, Done state and exit code', () => {
    // base64('HELLO') = SEVMTE8=, base64('ERR') = RVJSUg==
    const body = Buffer.from(
      '<s:Envelope><s:Body><rsp:ReceiveResponse>' +
      '<rsp:Stream Name="stdout" CommandId="cid">SEVMTE8=</rsp:Stream>' +
      '<rsp:Stream Name="stderr" CommandId="cid">RVJS</rsp:Stream>' +
      '<rsp:CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">' +
      '<rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState>' +
      '</rsp:ReceiveResponse></s:Body></s:Envelope>', 'utf8');
    const r = parseReceiveResponse(body);
    expect(r.stdout.toString()).toBe('HELLO');
    expect(r.stderr.toString()).toBe('ERR');
    expect(r.exitCode).toBe(0);
    expect(r.done).toBe(true);
  });

  it('handles a still-running command (self-closed Pending state, no exit code)', () => {
    const body = Buffer.from(
      '<s:Envelope><s:Body><rsp:ReceiveResponse>' +
      '<rsp:Stream Name="stdout" CommandId="cid">UEFSVDE=</rsp:Stream>' +
      '<rsp:CommandState State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Pending"/>' +
      '</rsp:ReceiveResponse></s:Body></s:Envelope>', 'utf8');
    const r = parseReceiveResponse(body);
    expect(r.stdout.toString()).toBe('PART1');
    expect(r.done).toBe(false);
    expect(r.exitCode).toBeNull();
  });

  it('accumulates streams across multiple Stream elements', () => {
    const body = Buffer.from(
      '<rsp:ReceiveResponse>' +
      '<rsp:Stream Name="stdout">QUJD</rsp:Stream>' +
      '<rsp:Stream Name="stdout">REVGRw==</rsp:Stream>' +
      '</rsp:ReceiveResponse>', 'utf8');
    const r = parseReceiveResponse(body);
    expect(r.stdout.toString()).toBe('ABCDEFG');
  });
});

describe('parseFault', () => {
  it('extracts the WS-Man fault code and reason', () => {
    const body = Buffer.from(
      '<s:Envelope><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code>' +
      '<s:Reason><s:Text xml:lang="de-DE">Der Vorgang ist abgelaufen.</s:Text></s:Reason>' +
      '<s:Detail><wsmx:WSManFault Code="2150858793" Message="x">' +
      '<wsmx:MachineName>DESKTOP-I56TGIA</wsmx:MachineName></wsmx:WSManFault></s:Detail>' +
      '</s:Fault></s:Body></s:Envelope>', 'utf8');
    const [code, reason] = parseFault(body);
    expect(code).toBe('2150858793');
    expect(reason).toBe('Der Vorgang ist abgelaufen.');
  });

  it('returns nulls for non-fault bodies', () => {
    const [code, reason] = parseFault(Buffer.from('<s:Envelope><s:Body/></s:Envelope>', 'utf8'));
    expect(code).toBeNull();
    expect(reason).toBeNull();
  });
});

describe('extractChallengeToken', () => {
  it('extracts a bare NTLM token', () => {
    expect(extractChallengeToken('NTLM TlRMTVNTUAABAAAAB7IAAAAA')).toBe('TlRMTVNTUAABAAAAB7IAAAAA');
  });

  it('extracts a token under the Negotiate label', () => {
    expect(extractChallengeToken('Negotiate TlRMTVNTUAACAAAAGAAR')).toBe('TlRMTVNTUAACAAAAGAAR');
  });

  it('returns null without a token', () => {
    expect(extractChallengeToken('Basic realm=x')).toBeNull();
    expect(extractChallengeToken('')).toBeNull();
  });
});