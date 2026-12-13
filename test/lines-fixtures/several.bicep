// Several storage accounts of the same type, declared out of any alphabetical order.
// resource decoy 'Microsoft.Storage/storageAccounts@2023-01-01' = { name: 'decoy' }
param location string = 'australiaeast'
param suffix string = 'dev'
var names = [
  'a'
  'b'
]

@description('The first account.')
resource first 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'stfirstlines'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: false
  }
}

resource second 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'stsecond${suffix}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_0'
  }
}

resource looped 'Microsoft.Storage/storageAccounts@2023-01-01' = [for n in names: {
  name: 'stloop${n}'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
  }
}]

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = if (location == 'australiaeast') {
  name: 'kvlines001'
  location: location
  properties: {
    sku: { family: 'A', name: 'standard' }
    tenantId: subscription().tenantId
    enableSoftDelete: false
  }
}

resource third 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: 'stthirdlines'
  location: location
  sku: { name: 'Standard_LRS' }
  kind: 'StorageV2'
  properties: {
    allowBlobPublicAccess: true
  }
  resource blobs 'blobServices' = {
    name: 'default'
    properties: {
      deleteRetentionPolicy: { enabled: false }
    }
  }
}

resource existingAccount 'Microsoft.Storage/storageAccounts@2023-01-01' existing = {
  name: 'stexisting'
}
