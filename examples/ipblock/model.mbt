///|
priv struct IpBlock {
  cidr : String
  except : Array[String]
}

///|
priv enum Direction {
  Ingress
  Egress
}

///|
// Independent observations at the two policy checks of one directed query.
priv struct Observations {
  ingress_source : String?
  egress_destination : String?
}

///|
priv enum ExceptionError {
  InvalidNetwork
  WrongFamily
  EqualParent
  NotContained
}

///|
priv enum Outcome {
  Matched
  Outside
  OtherFamily
  Excluded(Int32)
  Missing
  BadAddress
  BadCidr
  BadException(Int32, ExceptionError)
}
