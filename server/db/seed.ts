import crypto from 'node:crypto';
import { GAZETTEER_PLACES } from '../../shared/gazetteerData.js';
import type { ResourceInventoryItem, UserRole } from '../../shared/index.js';
import type { CrisisRepository } from './schema.js';

export const DEFAULT_ROLES: ReadonlyArray<{
  id: string;
  name: UserRole;
  permissions: string[];
}> = [
  {
    id: 'role-admin',
    name: 'admin',
    permissions: ['*'],
  },
  {
    id: 'role-supervisor',
    name: 'supervisor',
    permissions: [
      'incidents:read',
      'incidents:triage',
      'incidents:verify',
      'incidents:escalate',
      'incidents:link',
      'incidents:clear',
      'eval:live',
      'audit:read',
      'system:read',
    ],
  },
  {
    id: 'role-operator',
    name: 'operator',
    permissions: [
      'incidents:read',
      'incidents:triage',
      'incidents:verify',
      'incidents:link',
      'resources:read',
    ],
  },
  {
    id: 'role-analyst',
    name: 'analyst',
    permissions: [
      'incidents:read',
      'eval:deterministic',
      'audit:read',
      'clusters:read',
      'system:read',
    ],
  },
  {
    id: 'role-ingest-gateway',
    name: 'ingest_gateway',
    permissions: ['incidents:triage', 'media:upload'],
  },
];

export const DEFAULT_RESOURCE_INVENTORY: ReadonlyArray<ResourceInventoryItem> = [
  {
    id: 'res-ndrf-boat-gosaba',
    unitName: 'NDRF 2nd Bn Water Rescue Unit — Gosaba',
    teamType: 'NDRF / Riverine Boat Rescue',
    category: 'rescue_boat',
    baseLocation: 'Gosaba',
    coordinates: { lat: 22.1652, lng: 88.8079 },
    totalUnits: 6,
    availableUnits: 4,
    status: 'available',
  },
  {
    id: 'res-boat-kakdwip',
    unitName: 'Coastal Motorized Boat Detachment — Kakdwip',
    teamType: 'Coastal Rescue Boat Team',
    category: 'rescue_boat',
    baseLocation: 'Kakdwip',
    coordinates: { lat: 21.876, lng: 88.1853 },
    totalUnits: 5,
    availableUnits: 3,
    status: 'available',
  },
  {
    id: 'res-boat-canning',
    unitName: 'SDRF Flood Boat Squad — Canning',
    teamType: 'SDRF Boat & Evacuation Team',
    category: 'rescue_boat',
    baseLocation: 'Canning',
    coordinates: { lat: 22.3104, lng: 88.6579 },
    totalUnits: 4,
    availableUnits: 2,
    status: 'limited',
  },
  {
    id: 'res-amb-howrah',
    unitName: '108 Emergency Ambulance Fleet — Howrah',
    teamType: 'Emergency Medical & Ambulance',
    category: 'ambulance',
    baseLocation: 'Howrah Station',
    coordinates: { lat: 22.5839, lng: 88.3426 },
    totalUnits: 8,
    availableUnits: 5,
    status: 'available',
  },
  {
    id: 'res-amb-saltlake',
    unitName: 'Bidhannagar Trauma Ambulance Unit — Salt Lake',
    teamType: 'Emergency Medical & Ambulance',
    category: 'ambulance',
    baseLocation: 'Salt Lake Sector V',
    coordinates: { lat: 22.5726, lng: 88.4339 },
    totalUnits: 6,
    availableUnits: 4,
    status: 'available',
  },
  {
    id: 'res-med-diamond-harbour',
    unitName: 'Mobile Medical & Triage Team — Diamond Harbour',
    teamType: 'Mobile Medical Team',
    category: 'medical_team',
    baseLocation: 'Diamond Harbour',
    coordinates: { lat: 22.1927, lng: 88.1895 },
    totalUnits: 3,
    availableUnits: 2,
    status: 'available',
  },
  {
    id: 'res-power-behala',
    unitName: 'WBSEDCL High-Voltage Isolation Crew — Behala',
    teamType: 'Electrical Hazard & Power Crew',
    category: 'power_crew',
    baseLocation: 'Behala',
    coordinates: { lat: 22.4981, lng: 88.3111 },
    totalUnits: 4,
    availableUnits: 3,
    status: 'available',
  },
  {
    id: 'res-road-jadavpur',
    unitName: 'KMDA / PWD Tree & Road Clearance Squad — Jadavpur',
    teamType: 'Road Clearance & Debris Crew',
    category: 'road_crew',
    baseLocation: 'Jadavpur',
    coordinates: { lat: 22.4955, lng: 88.3709 },
    totalUnits: 5,
    availableUnits: 4,
    status: 'available',
  },
  {
    id: 'res-relief-digha',
    unitName: 'Purba Medinipur Relief & Dry Ration Depot — Digha',
    teamType: 'Food, Water & Medical Supply',
    category: 'relief_kit',
    baseLocation: 'Digha',
    coordinates: { lat: 21.6266, lng: 87.5074 },
    totalUnits: 250,
    availableUnits: 210,
    status: 'available',
  },
  {
    id: 'res-shelter-sagar',
    unitName: 'Sagar Island Multipurpose Cyclone Shelter #04',
    teamType: 'Shelter Coordination Unit',
    category: 'shelter',
    baseLocation: 'Sagar Island',
    coordinates: { lat: 21.6524, lng: 88.0753 },
    totalUnits: 400,
    availableUnits: 265,
    status: 'available',
  },
  {
    id: 'res-shelter-dumdum',
    unitName: 'Dum Dum Municipal Relief Camp',
    teamType: 'Shelter Coordination Unit',
    category: 'shelter',
    baseLocation: 'Dum Dum',
    coordinates: { lat: 22.622, lng: 88.4197 },
    totalUnits: 300,
    availableUnits: 190,
    status: 'available',
  },
];

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

export interface SeedOptions {
  nodeEnv?: string;
  seedDemoUsers?: boolean;
}

export function seedDatabase(
  repo: CrisisRepository,
  options: SeedOptions = {},
): {
  rolesSeeded: number;
  usersSeeded: number;
  locationsSeeded: number;
  resourcesSeeded: number;
} {
  for (const role of DEFAULT_ROLES) {
    repo.upsertRole(role);
  }

  let usersSeeded = 0;
  const envName = (options.nodeEnv ?? process.env.NODE_ENV ?? '').trim().toLowerCase();
  const isProd = envName === 'production' || envName === 'prod';
  const shouldSeedDemoUsers = options.seedDemoUsers ?? !isProd;

  if (shouldSeedDemoUsers) {
    const demoUsers: Array<{
      id: string;
      username: string;
      displayName: string;
      role: UserRole;
      token: string;
    }> = [
      {
        id: 'user-demo-admin',
        username: 'demo-admin',
        displayName: 'District Control Admin (Demo)',
        role: 'admin',
        token: process.env.DEMO_ADMIN_TOKEN?.trim() || 'demo-admin-local-token',
      },
      {
        id: 'user-demo-supervisor',
        username: 'demo-supervisor',
        displayName: 'Shift Supervisor (Demo)',
        role: 'supervisor',
        token:
          process.env.DEMO_SUPERVISOR_TOKEN?.trim() ||
          'demo-supervisor-local-token',
      },
      {
        id: 'user-demo-operator',
        username: 'demo-operator',
        displayName: 'Triage Operator (Demo)',
        role: 'operator',
        token:
          process.env.DEMO_OPERATOR_TOKEN?.trim() || 'demo-operator-local-token',
      },
      {
        id: 'user-demo-analyst',
        username: 'demo-analyst',
        displayName: 'Evaluation Analyst (Demo)',
        role: 'analyst',
        token:
          process.env.DEMO_ANALYST_TOKEN?.trim() || 'demo-analyst-local-token',
      },
    ];
    for (const u of demoUsers) {
      repo.upsertUser({
        id: u.id,
        username: u.username,
        displayName: u.displayName,
        role: u.role,
        tokenHash: hashToken(u.token),
        active: true,
      });
      usersSeeded += 1;
    }
  }

  for (const place of GAZETTEER_PLACES) {
    repo.upsertLocation({
      canonicalKey: place.canonicalKey,
      name: place.name,
      district: place.district,
      lat: place.coordinates.lat,
      lng: place.coordinates.lng,
      aliases: place.aliases,
      category: 'gazetteer',
    });
  }

  for (const item of DEFAULT_RESOURCE_INVENTORY) {
    repo.upsertResourceInventory(item);
  }

  return {
    rolesSeeded: DEFAULT_ROLES.length,
    usersSeeded,
    locationsSeeded: GAZETTEER_PLACES.length,
    resourcesSeeded: DEFAULT_RESOURCE_INVENTORY.length,
  };
}
