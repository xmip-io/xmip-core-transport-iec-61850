# xmip-core-transport-iec-61850

IEC 61850 transport: the substation's standard, spoken as a client of the Manufacturing Message Specification (MMS) over ISO transport (COTP, the xmip-core-transport-cotp technology) on the Transmission Control Protocol (TCP), port 102 by the standard. One Stream is one domain-specific variable of the server, a domain and an item, an octet string of any length segmented to the transport's unit size. A Receive Location reads its variable from the server its address names each poll; a Send Location writes it. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

Both read and write on an association initiated once per server and kept (`transport::Pool`); one the server closed is replaced. An arrival's origin names the server and the variable, `iec61850://host:102/XMIP/Stream`. A send target is the same form, read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net), or a bare `host:port` for the Location's own variable. The MMS protocol data units are read and written on the estate's X.690 reader, xmip-core-library-asn1. `Session` is one client's worth of server, for tests and the loopback.

## Acknowledgement

A receive is an MMS read of the variable, which consumes nothing at the
server. Its verdict therefore has nothing to tell the server, whichever it is:
a receive cycle that did not complete loses nothing, and the next read finds
the variable again. The variable's bytes arrive whole.

## Security

- **The wire.** In the clear, both sides: plain COTP over TCP.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** IEC 62351's Transport Layer Security (TLS) profile for MMS, and its authentication (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `iec61850`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `domain` | both | `XMIP` | the domain of the variable a Stream is |
| `item` | both | `Stream` | that variable's item within its domain |
| `timeout` | both | optional | the wait on a stalled peer; unbounded if absent |

The declaration also holds `STREAM_DOMAIN` and `STREAM_ITEM`, the defaults the code reads. The cotp and ethernet technologies and X.690 are behind the default feature.

## Not built yet

- ISO session, presentation and the Association Control Service Element (ACSE) between COTP and MMS: the MMS unit rides directly in the COTP message, so a server that insists on the three layers refuses it (open problem 312).
- A Location on GOOSE (Generic Object Oriented Substation Event): `goose` builds and reads the publisher's frame on raw Ethernet with a Stream as its data set, and no Location publishes or subscribes.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
