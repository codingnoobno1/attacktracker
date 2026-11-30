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

# Resource Group per Azure Region so temporary runners can be deployed & destroyed cleanly
resource "azurerm_resource_group" "runner_rg" {
  for_each = var.runners
  name     = "rg-sentinel-runner-${each.key}"
  location = each.value.location
  tags = {
    project     = "sentinel-map-exhibition"
    temporary   = "true"
    attack_role = each.value.tool
  }
}

resource "azurerm_virtual_network" "runner_vnet" {
  for_each            = var.runners
  name                = "vnet-runner-${each.key}"
  address_space       = ["10.50.0.0/16"]
  location            = azurerm_resource_group.runner_rg[each.key].location
  resource_group_name = azurerm_resource_group.runner_rg[each.key].name
}

resource "azurerm_subnet" "runner_subnet" {
  for_each             = var.runners
  name                 = "snet-runner-${each.key}"
  resource_group_name  = azurerm_resource_group.runner_rg[each.key].name
  virtual_network_name = azurerm_virtual_network.runner_vnet[each.key].name
  address_prefixes     = ["10.50.1.0/24"]
}

resource "azurerm_public_ip" "runner_pip" {
  for_each            = var.runners
  name                = "pip-runner-${each.key}"
  location            = azurerm_resource_group.runner_rg[each.key].location
  resource_group_name = azurerm_resource_group.runner_rg[each.key].name
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "runner_nic" {
  for_each            = var.runners
  name                = "nic-runner-${each.key}"
  location            = azurerm_resource_group.runner_rg[each.key].location
  resource_group_name = azurerm_resource_group.runner_rg[each.key].name

  ip_configuration {
    name                          = "internal"
    subnet_id                     = azurerm_subnet.runner_subnet[each.key].id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.runner_pip[each.key].id
  }
}

resource "azurerm_linux_virtual_machine" "runner_vm" {
  for_each            = var.runners
  name                = "tf-runner-azure-${each.key}"
  resource_group_name = azurerm_resource_group.runner_rg[each.key].name
  location            = azurerm_resource_group.runner_rg[each.key].location
  size                = var.vm_size
  admin_username      = "azureuser"
  network_interface_ids = [
    azurerm_network_interface.runner_nic[each.key].id,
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

  # Temporary authorized attack-simulation script strictly targeting your own honeypot IP
  custom_data = base64encode(templatefile("${path.module}/cloud-init/runner-init.sh.tftpl", {
    honeypot_ip       = var.honeypot_target_ip
    honeypot_http_port = var.honeypot_http_port
    azure_region      = each.value.location
    vm_name           = "tf-runner-azure-${each.key}"
    tool              = each.value.tool
    duration_minutes  = var.duration_minutes
  }))

  tags = {
    project   = "sentinel-map-exhibition"
    temporary = "true"
    tool      = each.value.tool
  }
}
