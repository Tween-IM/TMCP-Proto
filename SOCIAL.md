# TMCP Social Video Extension Protocol

**Document ID:** TMCP-002  
**Category:** Proposed Standard  
**Date:** May 2026  
**Authors:** Ezeani Emmanuel  
**Handle:** @mona:tween.im  
**Extends:** TMCP-001

---

## Abstract

This document specifies the TMCP Social Video Extension, an extension to the Tween Mini-App Communication Protocol (TMCP) for short-form video, social profiles, creator relationships, engagement events, and recommendation feeds. The extension defines protocol contracts between Tween clients, the TMCP Server, a Social Service, media processing infrastructure, and Matrix event delivery without modifying Matrix/Synapse core protocol.

The Social Video Extension is independent from the TMCP Commerce Extension. Implementations MAY integrate social content with commerce objects through stable references, but social video publishing, playback, engagement, and discovery MUST operate without requiring commerce capabilities.

---

## Status of This Memo

This document specifies a Proposed Standard protocol for the Tween community and requests discussion and suggestions for improvement. Distribution of this memo is unlimited.

---

## Copyright Notice

Copyright (c) 2026 Tween IM. All rights reserved.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Architecture Overview](#2-architecture-overview)
3. [Data Model](#3-data-model)
4. [Authorization Scopes](#4-authorization-scopes)
5. [Social API Endpoints](#5-social-api-endpoints)
6. [Feed and Ranking Requirements](#6-feed-and-ranking-requirements)
7. [Media Processing Requirements](#7-media-processing-requirements)
8. [Matrix Events](#8-matrix-events)
9. [Client Bridge Extensions](#9-client-bridge-extensions)
10. [Commerce Integration Points](#10-commerce-integration-points)
11. [Security, Privacy, and Moderation](#11-security-privacy-and-moderation)
12. [Error Codes](#12-error-codes)
13. [IANA Considerations](#13-iana-considerations)
14. [References](#14-references)
15. [Appendix: Protocol Flow Examples](#15-appendix-protocol-flow-examples)

---

## 1. Introduction

### 1.1 Motivation

TMCP-001 defines a secure mini-app, wallet, payment, storage, webhook, and Matrix event foundation. This extension adds a first-party social media surface for short-form vertical video, creator discovery, engagement, follows, comments, and sharing. The extension is intended to support experiences comparable to short-form video platforms while preserving TMCP's core constraints:

- No modification to Matrix/Synapse core protocol
- TEP token authorization for user-facing operations
- Matrix Application Service compatibility for event delivery
- Native client rendering for official social surfaces
- Clear separation between protocol contracts and internal service implementation

### 1.2 Design Goals

**MUST Requirements:**

- Support short-form video publishing, playback, engagement, and discovery
- Support creator profiles and follow relationships
- Support public, followers-only, and unlisted content visibility
- Use TMCP scopes for authorization
- Use `m.tween.social.*` Matrix event types for social notifications
- Keep commerce integration optional and reference-based
- Preserve user privacy controls, block lists, and moderation decisions

**SHOULD Requirements:**

- Support adaptive video variants and thumbnails
- Support low-latency feed pagination
- Support watch, like, comment, share, and follow analytics
- Support client-side feed resume cursors
- Support moderation review before or after publication according to policy

### 1.3 Scope

This extension defines:

- Social video entities and lifecycle states
- Social API endpoints exposed by TMCP Server
- Internal Social Service responsibilities
- Scope definitions for social capabilities
- Matrix event payloads for notifications and client synchronization
- Optional references to commerce objects
- Moderation and privacy requirements

This extension does NOT define:

- Internal recommendation algorithms
- Media transcoding implementation details
- CDN provider configuration
- Commerce catalog, cart, checkout, order, or merchant protocols
- Client user interface layout

---

## 2. Architecture Overview

### 2.1 System Components

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Tween Client                                │
│  - Matrix SDK                                                       │
│  - TMCP Bridge                                                      │
│  - Native social video surface                                      │
│  - Mini-app runtime                                                 │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ TEP Token
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                         TMCP Server                                 │
│  - Validates TEP tokens and scopes                                  │
│  - Proxies social requests                                          │
│  - Emits m.tween.social.* Matrix events                             │
│  - Enforces Matrix-derived user, block, and room context             │
└──────────────────────────────┬──────────────────────────────────────┘
                               │ Internal service auth
                               ▼
┌─────────────────────────────────────────────────────────────────────┐
│                         Social Service                              │
│  - Video metadata and lifecycle                                     │
│  - Creator graph                                                    │
│  - Engagement state                                                 │
│  - Feed aggregation                                                 │
│  - Moderation state                                                 │
└───────────────┬──────────────────────────┬──────────────────────────┘
                │                          │
                ▼                          ▼
┌──────────────────────────┐    ┌─────────────────────────────────────┐
│ Media Processing Service │    │ Matrix Homeserver                   │
│ - Upload sessions        │    │ - User identity                     │
│ - Transcoding            │    │ - Rooms and notifications           │
│ - Thumbnails             │    │ - Block/membership context          │
└──────────────────────────┘    └─────────────────────────────────────┘
```

### 2.2 TMCP Server Role

The TMCP Server MUST:

1. Validate TEP tokens and social scopes for each request.
2. Extract `user_id`, `client_id`, `wallet_id`, and `authorization_context` from the TEP token.
3. Forward authorized requests to the Social Service using internal service authentication.
4. Enforce Matrix-derived block lists and account suspension status before returning user-visible social data.
5. Emit Matrix events for social notifications where required.
6. Apply rate limits and abuse controls before forwarding write operations.

### 2.3 Social Service Role

The Social Service MUST:

1. Store social video metadata and lifecycle state.
2. Store creator profile, follow, like, comment, share, and view state.
3. Generate feed responses from eligible content.
4. Enforce content visibility, moderation state, and deletion state.
5. Maintain idempotency for write operations that may be retried.

The Social Service MUST NOT:

- Issue TEP tokens.
- Store Matrix access tokens.
- Bypass TMCP Server authorization.
- Require commerce objects for social video operation.

### 2.4 Media Processing Role

The Media Processing Service MUST:

1. Accept media references only after TMCP Server authorizes an upload session.
2. Produce playback variants suitable for supported clients.
3. Produce poster images and thumbnails.
4. Report processing status to the Social Service.
5. Prevent playback of content that is deleted, rejected, or unavailable by policy.

---

## 3. Data Model

### 3.1 SocialVideo

```typescript
interface SocialVideo {
  id: string;
  creator_id: string;
  media: SocialMediaAsset;
  caption?: string;
  visibility: SocialVisibility;
  status: SocialVideoStatus;
  moderation_status: ModerationStatus;
  commerce_refs?: CommerceReference[];
  created_at: string;
  updated_at: string;
  published_at?: string;
  deleted_at?: string;
}

interface SocialMediaAsset {
  upload_id: string;
  playback_url?: string;
  thumbnail_url?: string;
  duration_seconds?: number;
  width?: number;
  height?: number;
  variants?: MediaVariant[];
}

interface MediaVariant {
  url: string;
  format: "hls" | "dash" | "mp4";
  bitrate?: number;
  width?: number;
  height?: number;
}

type SocialVisibility = "public" | "followers" | "unlisted" | "private";
type SocialVideoStatus = "draft" | "processing" | "published" | "deleted" | "unavailable";
type ModerationStatus = "pending" | "approved" | "rejected" | "limited";
```

### 3.2 CreatorProfile

```typescript
interface CreatorProfile {
  user_id: string;
  handle: string;
  display_name?: string;
  avatar_url?: string;
  bio?: string;
  follower_count: number;
  following_count: number;
  video_count: number;
  verified: boolean;
  commerce_storefront_id?: string;
  created_at: string;
  updated_at: string;
}
```

### 3.3 Engagement Objects

```typescript
interface SocialView {
  video_id: string;
  viewer_id: string;
  watched_ms: number;
  completed: boolean;
  viewed_at: string;
}

interface SocialLike {
  video_id: string;
  user_id: string;
  created_at: string;
}

interface SocialComment {
  id: string;
  video_id: string;
  author_id: string;
  parent_comment_id?: string;
  body: string;
  status: "active" | "deleted" | "hidden";
  created_at: string;
  updated_at: string;
}

interface SocialFollow {
  follower_id: string;
  creator_id: string;
  status: "active" | "muted" | "blocked";
  created_at: string;
}
```

### 3.4 CommerceReference

Commerce references are optional links from social content to TMCP Commerce objects.

```typescript
interface CommerceReference {
  type: "product" | "merchant" | "storefront" | "collection";
  id: string;
  source: "tmcp-commerce";
}
```

Social clients MUST treat commerce references as opaque identifiers unless the user has appropriate Commerce scopes.

---

## 4. Authorization Scopes

### 4.1 Scope Definitions

| Scope | Description | Sensitivity | User Approval |
|-------|-------------|-------------|---------------|
| `social:read` | Read public and authorized social content | Low | Yes |
| `social:write` | Publish and manage own social content | Medium | Yes |
| `social:engage` | Like, comment, follow, share, and record views | Medium | Yes |
| `social:moderate` | Moderate social content and profiles | Critical | Admin only |
| `social:analytics` | Read creator analytics for own content | Medium | Yes |

### 4.2 Scope Requirements

| Operation | Required Scope | Additional Checks |
|-----------|----------------|-------------------|
| Get feed | `social:read` | Content visibility and moderation state |
| Get video | `social:read` | Viewer authorized for visibility |
| Create upload session | `social:write` | Account eligible to post |
| Publish video | `social:write` | Media processed and accepted |
| Delete own video | `social:write` | Authenticated user is creator |
| Like/comment/share | `social:engage` | Viewer authorized for video |
| Follow creator | `social:engage` | Creator not blocked or suspended |
| Read own analytics | `social:analytics` | Authenticated user is creator |
| Moderate content | `social:moderate` | Admin or official moderation context |

### 4.3 TEP Token Context

TEP tokens MAY include social context hints:

```json
{
  "iss": "https://tmcp.tween.example",
  "sub": "@alice:tween.example",
  "aud": "ma_tweenwall",
  "scope": "social:read social:write social:engage",
  "social_context": {
    "creator_profile_exists": true,
    "unread_social_notifications": 3
  }
}
```

Clients MUST treat social context claims as hints. Servers MUST enforce authorization using current server state.

---

## 5. Social API Endpoints

All endpoints require `Authorization: Bearer <TEP_TOKEN>` unless otherwise specified.

### 5.1 Create Upload Session

```http
POST /api/v1/social/uploads HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "media_type": "video/mp4",
  "size_bytes": 18203455,
  "duration_seconds": 42,
  "idempotency_key": "uuid-upload-001"
}
```

**Required Scope:** `social:write`

**Response:**

```json
{
  "upload_id": "upl_abc123",
  "status": "pending_upload",
  "upload_url": "https://upload.tween.example/social/upl_abc123",
  "expires_at": "2026-05-27T13:00:00Z"
}
```

### 5.2 Publish Video

```http
POST /api/v1/social/videos HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "upload_id": "upl_abc123",
  "caption": "Weekend market finds",
  "visibility": "public",
  "commerce_refs": [
    {
      "type": "product",
      "id": "prod_123",
      "source": "tmcp-commerce"
    }
  ],
  "idempotency_key": "uuid-video-001"
}
```

**Required Scope:** `social:write`

**Response:**

```json
{
  "video_id": "vid_abc123",
  "status": "processing",
  "moderation_status": "pending",
  "created_at": "2026-05-27T12:10:00Z"
}
```

### 5.3 Get Feed

```http
GET /api/v1/social/feed?type=for_you&limit=20&cursor=cur_abc HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `social:read`

**Query Parameters:**

| Parameter | Values | Default |
|-----------|--------|---------|
| `type` | `for_you`, `following`, `creator`, `saved` | `for_you` |
| `creator_id` | Matrix User ID | Required when `type=creator` |
| `limit` | 1-50 | 20 |
| `cursor` | Server-issued cursor | None |

**Response:**

```json
{
  "items": [
    {
      "video_id": "vid_abc123",
      "creator": {
        "user_id": "@alice:tween.example",
        "handle": "alice",
        "display_name": "Alice",
        "avatar_url": "mxc://tween.example/avatar_alice"
      },
      "media": {
        "playback_url": "https://cdn.tween.example/social/vid_abc123/master.m3u8",
        "thumbnail_url": "https://cdn.tween.example/social/vid_abc123/poster.jpg",
        "duration_seconds": 42
      },
      "caption": "Weekend market finds",
      "engagement": {
        "liked_by_me": false,
        "like_count": 1200,
        "comment_count": 42,
        "share_count": 9
      },
      "commerce_refs": [
        {
          "type": "product",
          "id": "prod_123",
          "source": "tmcp-commerce"
        }
      ],
      "published_at": "2026-05-27T12:15:00Z"
    }
  ],
  "next_cursor": "cur_def",
  "has_more": true
}
```

### 5.4 Get Video

```http
GET /api/v1/social/videos/{video_id} HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `social:read`

### 5.5 Record View

```http
POST /api/v1/social/videos/{video_id}/views HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "watched_ms": 18000,
  "completed": false,
  "session_id": "sess_abc123"
}
```

**Required Scope:** `social:engage`

View recording MUST be idempotent for the tuple `(video_id, viewer_id, session_id)`.

### 5.6 Like or Unlike Video

```http
PUT /api/v1/social/videos/{video_id}/like HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

```http
DELETE /api/v1/social/videos/{video_id}/like HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `social:engage`

### 5.7 Comments

```http
POST /api/v1/social/videos/{video_id}/comments HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
Content-Type: application/json

{
  "body": "This is useful.",
  "parent_comment_id": null,
  "idempotency_key": "uuid-comment-001"
}
```

**Required Scope:** `social:engage`

```http
GET /api/v1/social/videos/{video_id}/comments?limit=50&cursor=cur_abc HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `social:read`

### 5.8 Follow or Unfollow Creator

```http
PUT /api/v1/social/creators/{creator_id}/follow HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

```http
DELETE /api/v1/social/creators/{creator_id}/follow HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `social:engage`

### 5.9 Delete Video

```http
DELETE /api/v1/social/videos/{video_id} HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `social:write`

**Response:**

```json
{
  "video_id": "vid_abc123",
  "status": "deleted",
  "deleted_at": "2026-05-27T12:45:00Z"
}
```

### 5.10 Creator Analytics

```http
GET /api/v1/social/videos/{video_id}/analytics HTTP/1.1
Host: tmcp.example.com
Authorization: Bearer <TEP_TOKEN>
```

**Required Scope:** `social:analytics`

The server MUST return analytics only to the video creator or an authorized moderator.

---

## 6. Feed and Ranking Requirements

### 6.1 Feed Eligibility

A video MUST NOT appear in a feed unless:

1. `status` is `published`.
2. `moderation_status` is `approved` or policy permits limited distribution.
3. The viewer is authorized by `visibility`.
4. Neither creator nor viewer has blocked the other.
5. The creator account is not suspended.

### 6.2 Feed Cursor Requirements

Feed cursors MUST:

- Be opaque to clients.
- Include enough server-side state to resume pagination.
- Expire no sooner than 15 minutes after issuance.
- Not expose ranking signals or user identifiers in plaintext.

### 6.3 Ranking Transparency

The protocol does not define the recommendation algorithm. Implementations SHOULD expose coarse feed reason codes where policy permits:

| Reason Code | Description |
|-------------|-------------|
| `following` | Viewer follows creator |
| `popular_nearby` | Content is popular in a relevant region |
| `similar_engagement` | Content resembles prior viewer engagement |
| `fresh` | Newly published eligible content |

---

## 7. Media Processing Requirements

The Social Service MUST track media processing state:

```
pending_upload -> uploaded -> processing -> ready
                                ↓
                              failed
```

Publishing MUST NOT make video playback available until media state is `ready` and moderation policy allows distribution.

Media playback URLs SHOULD be short-lived or signed. Clients MUST be prepared to refresh expired playback URLs by requesting the video resource again.

---

## 8. Matrix Events

TMCP defines social event types in the `m.tween.social.*` namespace.

| Event Type | Purpose | Recipient |
|------------|---------|-----------|
| `m.tween.social.video.published` | Creator published a video | Followers or relevant rooms |
| `m.tween.social.video.deleted` | Creator deleted a video | Clients with cached item |
| `m.tween.social.like.created` | User liked a creator's video | Creator notification |
| `m.tween.social.comment.created` | User commented on a video | Creator and thread participants |
| `m.tween.social.follow.created` | User followed a creator | Creator notification |
| `m.tween.social.moderation.updated` | Content moderation state changed | Creator or moderators |

### 8.1 Video Published Event

```json
{
  "type": "m.tween.social.video.published",
  "sender": "@_tmcp_social:tween.example",
  "content": {
    "video_id": "vid_abc123",
    "creator_id": "@alice:tween.example",
    "thumbnail_url": "mxc://tween.example/social_thumb_abc123",
    "published_at": "2026-05-27T12:15:00Z"
  }
}
```

### 8.2 Comment Created Event

```json
{
  "type": "m.tween.social.comment.created",
  "sender": "@_tmcp_social:tween.example",
  "content": {
    "video_id": "vid_abc123",
    "comment_id": "cmt_abc123",
    "author_id": "@bob:tween.example",
    "created_at": "2026-05-27T12:20:00Z"
  }
}
```

### 8.3 Virtual Social Bot

TMCP Server SHOULD register a virtual social bot user for system-generated social notifications.

| Attribute | Value |
|-----------|-------|
| User ID | `@_tmcp_social:tween.example` |
| Display Name | `Tween Social` |
| Purpose | Social notifications and synchronization events |

The virtual bot MUST use the Matrix Application Service token and MUST NOT impersonate end users.

---

## 9. Client Bridge Extensions

The following JSON-RPC methods extend TMCP-001 Section 10.

| Method | Direction | Required Scope | Description |
|--------|-----------|----------------|-------------|
| `tween.social.openVideo` | MA -> Host | `social:read` | Open native social viewer for a video |
| `tween.social.shareVideo` | MA -> Host | `social:engage` | Share a video to a Matrix room |
| `tween.social.openCreator` | MA -> Host | `social:read` | Open native creator profile |
| `tween.social.createPost` | MA -> Host | `social:write` | Start native video publishing flow |

### 9.1 Share Video Request

```json
{
  "jsonrpc": "2.0",
  "method": "tween.social.shareVideo",
  "params": {
    "video_id": "vid_abc123",
    "room_id": "!room:tween.example"
  },
  "id": 1
}
```

The host MUST validate user intent before sending a share into a room.

---

## 10. Commerce Integration Points

Social video and commerce are independent modules. A social video MAY include commerce references, but:

1. The Social Service MUST store commerce references as opaque IDs.
2. The Social Service MUST NOT require Commerce scopes to publish non-commerce video.
3. Clients MUST request Commerce APIs to resolve product, merchant, storefront, cart, checkout, or order details.
4. Commerce failures MUST NOT make non-commerce social content unavailable.
5. If a referenced commerce object is unavailable, clients SHOULD render the video without commerce controls.

---

## 11. Security, Privacy, and Moderation

### 11.1 Privacy Requirements

Servers MUST:

- Enforce block lists on all read and write paths.
- Enforce content visibility on feed, video, comment, and engagement endpoints.
- Prevent deleted or rejected videos from being returned to ordinary viewers.
- Avoid exposing viewer analytics to non-creators.
- Treat playback URLs as bearer-sensitive resources.

### 11.2 Moderation Requirements

Implementations MUST support:

- User reporting of videos and comments.
- Moderator state transitions for content.
- Removal or limiting of content without deleting creator account data.
- Audit logs for moderation actions.

### 11.3 Abuse Controls

TMCP Server SHOULD rate limit:

| Operation | Suggested Limit |
|-----------|-----------------|
| Publish video | 20 per hour |
| Create comment | 120 per hour |
| Like/unlike | 600 per hour |
| Follow/unfollow | 200 per day |
| Record view | 1200 per hour |

---

## 12. Error Codes

| Error Code | HTTP Status | Description |
|------------|-------------|-------------|
| `SOCIAL_SCOPE_REQUIRED` | 403 | Required social scope missing |
| `VIDEO_NOT_FOUND` | 404 | Video does not exist or is not visible |
| `VIDEO_NOT_READY` | 409 | Media processing is not complete |
| `VISIBILITY_DENIED` | 403 | Viewer is not authorized for this content |
| `CREATOR_SUSPENDED` | 403 | Creator account cannot publish or distribute content |
| `COMMENT_DISABLED` | 403 | Comments are disabled for the video |
| `MODERATION_REJECTED` | 403 | Content was rejected by moderation |
| `RATE_LIMITED` | 429 | Operation exceeded allowed rate |

---

## 13. IANA Considerations

### 13.1 Matrix Event Type Registration

This extension requests registration or reservation of the `m.tween.social.*` Matrix event namespace for TMCP social events.

### 13.2 OAuth Scope Registration

This extension requests registration of the following TMCP scopes:

- `social:read`
- `social:write`
- `social:engage`
- `social:analytics`
- `social:moderate`

---

## 14. References

### 14.1 Normative References

**[TMCP-001]** Ezeani, E., "Tween Mini-App Communication Protocol", TMCP-001, December 2025.

**[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.

**[RFC6749]** Hardt, D., "The OAuth 2.0 Authorization Framework", RFC 6749, October 2012.

**[RFC7519]** Jones, M., Bradley, J., and N. Sakimura, "JSON Web Token (JWT)", RFC 7519, May 2015.

**[Matrix-Spec]** The Matrix.org Foundation, "Matrix Specification v1.15", https://spec.matrix.org/v1.15/

**[JSON-RPC]** "JSON-RPC 2.0 Specification", https://www.jsonrpc.org/specification

### 14.2 Informative References

**[TMCP-003]** Ezeani, E., "TMCP Commerce Extension Protocol", TMCP-003, May 2026.

---

## 15. Appendix: Protocol Flow Examples

### 15.1 Publish and Distribute Video

```
Client -> TMCP Server: POST /api/v1/social/uploads
TMCP Server -> Social Service: create upload session
Client -> Media Service: upload media
Media Service -> Social Service: processing ready
Client -> TMCP Server: POST /api/v1/social/videos
TMCP Server -> Social Service: create video record
Social Service -> TMCP Server: published or processing state
TMCP Server -> Matrix: m.tween.social.video.published when eligible
Client -> TMCP Server: GET /api/v1/social/feed
```

### 15.2 Optional Commerce Reference Resolution

```
Client -> TMCP Server: GET /api/v1/social/feed
TMCP Server -> Client: video includes commerce_refs
Client -> TMCP Server: GET /api/v1/commerce/products/prod_123
TMCP Server -> Commerce Service: resolve product
TMCP Server -> Client: product card data
```
