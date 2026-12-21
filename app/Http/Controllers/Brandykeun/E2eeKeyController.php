<?php

namespace App\Http\Controllers\Brandykeun;

use App\Http\Controllers\Controller;
use App\Models\ChatRoom;
use App\Models\ChatRoomKey;
use App\Models\Interest;
use App\Models\UserE2eeKey;
use App\Services\Brandykeun\ActivePendampingResolver;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\ValidationException;
use stdClass;

class E2eeKeyController extends Controller
{
    public function __construct(
        private readonly ActivePendampingResolver $pendampingResolver,
    ) {}

    /**
     * Return the authenticated user's public key and, when requested,
     * public keys for peers who share an active chat room with the user.
     */
    public function index(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'user_ids' => ['nullable', 'array'],
            'user_ids.*' => ['integer', 'min:1'],
        ]);

        $user = $request->user();
        $myKey = UserE2eeKey::query()
            ->where('user_id', $user->id)
            ->first();

        $requestedIds = collect($validated['user_ids'] ?? [])
            ->map(fn ($id) => (int) $id)
            ->unique()
            ->values();

        $peerKeys = [];

        if ($requestedIds->isNotEmpty()) {
            $wardIds = $this->pendampingResolver->wardUserIdsFor($user->id);
            $actorIds = array_values(array_unique(array_merge([$user->id], $wardIds)));

            $rooms = ChatRoom::with('interest')
                ->where('status', '!=', 'blocked')
                ->whereHas('interest', function ($query) use ($actorIds) {
                    $query->where('status', '!=', Interest::STATUS_BERHENTI)
                        ->where(function ($sub) use ($actorIds) {
                            $sub->whereIn('sender_id', $actorIds)
                                ->orWhereIn('receiver_id', $actorIds);
                        });
                })
                ->get();

            $allowedMemberIds = [];
            foreach ($rooms as $room) {
                $members = $this->pendampingResolver->authorizedRoomMemberIds($room);
                if (in_array($user->id, $members, true)) {
                    $allowedMemberIds = array_merge($allowedMemberIds, $members);
                }
            }
            $allowedMemberIds = array_values(array_unique($allowedMemberIds));

            $targetIds = $requestedIds
                ->filter(fn (int $id) => in_array($id, $allowedMemberIds, true))
                ->values()
                ->all();

            if ($targetIds !== []) {
                $peerKeys = UserE2eeKey::query()
                    ->whereIn('user_id', $targetIds)
                    ->get()
                    ->mapWithKeys(fn (UserE2eeKey $record) => [
                        $record->user_id => [
                            'user_id' => $record->user_id,
                            'public_key_jwk' => $record->public_key_jwk,
                            'key_fingerprint' => $record->key_fingerprint,
                            'rotated_at' => $record->rotated_at?->toIso8601String(),
                        ],
                    ])
                    ->all();
            }
        }

        return response()->json([
            'myKey' => $myKey ? [
                'user_id' => $myKey->user_id,
                'public_key_jwk' => $myKey->public_key_jwk,
                'key_fingerprint' => $myKey->key_fingerprint,
                'rotated_at' => $myKey->rotated_at?->toIso8601String(),
            ] : null,
            'keys' => $peerKeys === [] ? new stdClass : $peerKeys,
        ]);
    }

    /**
     * Store or rotate the authenticated user's public RSA-OAEP JWK key.
     */
    public function store(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'public_key_jwk' => ['required', 'array'],
            'key_fingerprint' => ['required', 'string', 'size:64'],
        ]);

        $userId = (int) $request->user()->id;
        $existing = UserE2eeKey::query()->where('user_id', $userId)->first();
        $isRotation = $existing !== null && $existing->key_fingerprint !== $validated['key_fingerprint'];

        $record = UserE2eeKey::updateOrCreate(
            ['user_id' => $userId],
            [
                'public_key_jwk' => $validated['public_key_jwk'],
                'key_fingerprint' => $validated['key_fingerprint'],
                'rotated_at' => $isRotation ? now() : $existing?->rotated_at,
            ],
        );

        return response()->json([
            'key' => [
                'user_id' => $record->user_id,
                'public_key_jwk' => $record->public_key_jwk,
                'key_fingerprint' => $record->key_fingerprint,
                'rotated_at' => $record->rotated_at?->toIso8601String(),
            ],
        ]);
    }

    /**
     * Return room key envelopes for the current user and public keys of authorized room members.
     */
    public function showRoomKeys(Request $request, ChatRoom $room): JsonResponse
    {
        Gate::authorize('view', $room);

        $memberIds = $this->pendampingResolver->authorizedRoomMemberIds($room);

        $myKeys = ChatRoomKey::query()
            ->where('room_id', $room->id)
            ->where('user_id', $request->user()->id)
            ->whereNull('revoked_at')
            ->orderBy('key_version')
            ->get([
                'id',
                'room_id',
                'user_id',
                'key_version',
                'encrypted_room_key',
                'authorized_from',
            ]);

        $memberPublicKeys = UserE2eeKey::query()
            ->whereIn('user_id', $memberIds)
            ->get()
            ->mapWithKeys(fn (UserE2eeKey $key) => [
                $key->user_id => $key->public_key_jwk,
            ])
            ->all();

        $latestKeyVersion = (int) (ChatRoomKey::query()
            ->where('room_id', $room->id)
            ->max('key_version') ?? 0);

        // Siapa yang sudah dibungkuskan kunci versi berapa. `stale` berarti kunci
        // publik pengguna berubah setelah bungkusan dibuat (mis. perangkat baru),
        // sehingga pemegang kunci perlu membungkus ulang.
        $publicKeyUpdatedAt = UserE2eeKey::query()
            ->whereIn('user_id', $memberIds)
            ->pluck('updated_at', 'user_id');

        $wrapped = ChatRoomKey::query()
            ->where('room_id', $room->id)
            ->whereNull('revoked_at')
            ->get(['user_id', 'key_version', 'updated_at'])
            ->map(fn (ChatRoomKey $row) => [
                'user_id' => (int) $row->user_id,
                'key_version' => (int) $row->key_version,
                'stale' => $publicKeyUpdatedAt->has($row->user_id)
                    && $publicKeyUpdatedAt->get($row->user_id)->gt($row->updated_at),
            ])
            ->values();

        return response()->json([
            'myKeys' => $myKeys,
            'memberIds' => $memberIds,
            'memberPublicKeys' => $memberPublicKeys === [] ? new stdClass : $memberPublicKeys,
            'latestKeyVersion' => $latestKeyVersion,
            'wrapped' => $wrapped,
        ]);
    }

    /**
     * Store wrapped AES-GCM room keys for authorized members of the room.
     */
    public function storeRoomKeys(Request $request, ChatRoom $room): JsonResponse
    {
        Gate::authorize('view', $room);

        $validated = $request->validate([
            'key_version' => ['required', 'integer', 'min:1'],
            'keys' => ['required', 'array', 'min:1'],
            'keys.*.user_id' => ['required', 'integer'],
            'keys.*.encrypted_room_key' => ['required', 'string', 'max:4096'],
        ]);

        $authorizedMemberIds = $this->pendampingResolver->authorizedRoomMemberIds($room);

        foreach ($validated['keys'] as $index => $entry) {
            if (! in_array((int) $entry['user_id'], $authorizedMemberIds, true)) {
                throw ValidationException::withMessages([
                    "keys.{$index}.user_id" => ['Pengguna tidak termasuk anggota resmi ruang taaruf ini.'],
                ]);
            }
        }

        $keyVersion = (int) $validated['key_version'];
        $userId = (int) $request->user()->id;

        $result = DB::transaction(function () use ($room, $validated, $keyVersion, $userId): array {
            // Serialkan semua penulisan kunci per ruang agar versi tidak bentrok.
            ChatRoom::query()->whereKey($room->id)->lockForUpdate()->first();

            $latest = (int) (ChatRoomKey::query()->where('room_id', $room->id)->max('key_version') ?? 0);
            $holdsVersion = fn (int $version): bool => ChatRoomKey::query()
                ->where('room_id', $room->id)
                ->where('user_id', $userId)
                ->where('key_version', $version)
                ->whereNull('revoked_at')
                ->exists();

            if ($keyVersion === $latest + 1) {
                // Versi baru: hanya saat belum ada kunci sama sekali, atau oleh
                // anggota yang memegang versi terbaru (rotasi). Anggota baru
                // tidak boleh membuat versi sendiri.
                if ($latest > 0 && ! $holdsVersion($latest)) {
                    return ['conflict' => true, 'latest' => $latest];
                }
            } elseif ($keyVersion <= $latest && $keyVersion >= 1) {
                // Menambah bungkusan untuk versi yang sudah ada: hanya pemegangnya.
                if (! $holdsVersion($keyVersion)) {
                    return ['conflict' => true, 'latest' => $latest];
                }
            } else {
                return ['conflict' => true, 'latest' => $latest];
            }

            $publicKeyUpdatedAt = UserE2eeKey::query()
                ->whereIn('user_id', collect($validated['keys'])->pluck('user_id')->map(fn ($id) => (int) $id))
                ->pluck('updated_at', 'user_id');

            $now = now();
            $stored = 0;
            $skipped = 0;

            foreach ($validated['keys'] as $entry) {
                $targetId = (int) $entry['user_id'];
                $existing = ChatRoomKey::query()
                    ->where('room_id', $room->id)
                    ->where('user_id', $targetId)
                    ->where('key_version', $keyVersion)
                    ->first();

                if ($existing === null) {
                    ChatRoomKey::create([
                        'room_id' => $room->id,
                        'user_id' => $targetId,
                        'key_version' => $keyVersion,
                        'encrypted_room_key' => $entry['encrypted_room_key'],
                        'authorized_from' => $now,
                    ]);
                    $stored++;

                    continue;
                }

                // Bungkusan yang sudah ada tidak boleh ditimpa, kecuali kunci
                // publik pemiliknya berubah setelah bungkusan itu dibuat.
                $publicUpdated = $publicKeyUpdatedAt->get($targetId);
                if ($publicUpdated !== null && $publicUpdated->gt($existing->updated_at)) {
                    $existing->update([
                        'encrypted_room_key' => $entry['encrypted_room_key'],
                        'authorized_from' => $now,
                        'revoked_at' => null,
                    ]);
                    $stored++;
                } else {
                    $skipped++;
                }
            }

            return ['conflict' => false, 'stored' => $stored, 'skipped' => $skipped];
        });

        if ($result['conflict']) {
            return response()->json([
                'message' => 'Versi kunci ruang sudah berubah atau Anda tidak memegang versi tersebut. Muat ulang kunci ruang.',
                'latestKeyVersion' => $result['latest'],
            ], 409);
        }

        return response()->json([
            'status' => 'ok',
            'keyVersion' => $keyVersion,
            'storedCount' => $result['stored'],
            'skippedCount' => $result['skipped'],
        ]);
    }
}
