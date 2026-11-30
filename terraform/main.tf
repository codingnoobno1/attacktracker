terraform {
  required_version = ">= 1.5.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
}

# Resource Group per Azure region (5 global regions by default)
resource "azurerm_resource_group" "vm_rg" {
  for_each = var.azure_vms
  name     = "rg-sentinel-vm-${each.key}"
  location = each.value.location
  tags = {
    project = "sentinel-map-enterprise"
    role    = "vm-tracker-node"
    region  = each.value.location
  }
}

resource "azurerm_virtual_network" "vm_vnet" {
  for_each            = var.azure_vms
  name                = "vnet-sentinel-${each.key}"
  address_space       = ["10.60.0.0/16"]
  location            = azurerm_resource_group.vm_rg[each.key].location
  resource_group_name = azurerm_resource_group.vm_rg[each.key].name
}

resource "azurerm_subnet" "vm_subnet" {
  for_each             = var.azure_vms
  name                 = "snet-sentinel-${each.key}"
  resource_group_name  = azurerm_resource_group.vm_rg[each.key].name
  virtual_network_name = azurerm_virtual_network.vm_vnet[each.key].name
  address_prefixes     = ["10.60.1.0/24"]
}

resource "azurerm_network_security_group" "vm_nsg" {
  for_each            = var.azure_vms
  name                = "nsg-sentinel-${each.key}"
  location            = azurerm_resource_group.vm_rg[each.key].location
  resource_group_name = azurerm_resource_group.vm_rg[each.key].name

  security_rule {
    name                       = "AllowSSHFromAdmin"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = var.allowed_admin_cidr
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "AllowVMTrackerStatus"
    priority                   = 110
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = tostring(var.vm_tracker_port)
    source_address_prefix      = var.allowed_admin_cidr
    destination_address_prefix = "*"
  }
}

resource "azurerm_public_ip" "vm_pip" {
  for_each            = var.azure_vms
  name                = "pip-sentinel-${each.key}"
  location            = azurerm_resource_group.vm_rg[each.key].location
  resource_group_name = azurerm_resource_group.vm_rg[each.key].name
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "vm_nic" {
  for_each            = var.azure_vms
  name                = "nic-sentinel-${each.key}"
  location            = azurerm_resource_group.vm_rg[each.key].location
  resource_group_name = azurerm_resource_group.vm_rg[each.key].name

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.vm_subnet[each.key].id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.vm_pip[each.key].id
  }
}

resource "azurerm_network_interface_security_group_association" "vm_nic_nsg" {
  for_each                  = var.azure_vms
  network_interface_id      = azurerm_network_interface.vm_nic[each.key].id
  network_security_group_id = azurerm_network_security_group.vm_nsg[each.key].id
}

resource "azurerm_linux_virtual_machine" "tracked_vm" {
  for_each            = var.azure_vms
  name                = "sentinel-vm-${each.key}"
  resource_group_name = azurerm_resource_group.vm_rg[each.key].name
  location            = azurerm_resource_group.vm_rg[each.key].location
  size                = var.vm_size
  admin_username      = "azureuser"
  network_interface_ids = [
    azurerm_network_interface.vm_nic[each.key].id,
  ]

  admin_ssh_key {
    username   = "azureuser"
    public_key = var.ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts"
    version   = "latest"
  }

  custom_data = base64encode(templatefile("${path.module}/cloud-init/vm-tracker-init.sh.tftpl", {
    vm_name           = "sentinel-vm-${each.key}"
    azure_region      = each.value.location
    tracker_port      = var.vm_tracker_port
    server_py_content = file("${path.module}/vm-tracker-server/server.py")
  }))

  tags = {
    project = "sentinel-map-enterprise"
    role    = "vm-tracker-node"
    region  = each.value.location
  }
}
