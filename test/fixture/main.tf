# Wrong on purpose: the tests expect the scan to report these.
module "logs" {
  source = "./modules/bucket"
  name   = "example-logs"
}

resource "aws_s3_bucket" "copies" {
  for_each = toset(["one", "two"])
  bucket   = "example-${each.key}"
}

resource "aws_security_group" "ssh" {
  name        = "ssh"
  description = "SSH"
  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
